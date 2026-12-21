"""Authenticated CRUD endpoints for monitored Shopify stores, runs, and incidents."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.api.crypto import encrypt_optional_webhook, mask_optional_webhook
from app.api.deps import (
    db_session_dep,
    get_audit_pipeline,
    get_current_tenant,
    get_ssrf_guard,
    get_storage_client,
)
from app.api.routes.public_audit import build_audit_report_response
from app.api.schemas import (
    IncidentResponse,
    IncidentStatusUpdateRequest,
    PublicAuditCreateResponse,
    PublicAuditReportResponse,
    RunSummaryResponse,
    StoreAuditTriggerRequest,
    StoreCreateRequest,
    StoreListResponse,
    StoreResponse,
    StoreUpdateRequest,
)
from app.api.security import generate_public_token
from app.config import Settings, get_settings
from app.db.models import (
    PLAN_DEFAULT_INTERVAL_MINUTES,
    PLAN_LIMITS,
    AuditRun,
    Incident,
    IncidentStatus,
    PlanTier,
    RunTrigger,
    Store,
    Tenant,
)
from app.db.session import get_db_manager
from app.scanner.ssrf_guard import SSRFGuard
from app.services.audit_pipeline import AuditPipeline
from app.services.billing_quotas import (
    check_tenant_run_eligibility,
    enforce_grace_period_if_expired,
    is_grace_period_expired,
)
from app.services.csp_collector import ensure_store_csp_token
from app.services.storage import S3StorageClient
from app.worker.tasks import execute_audit_run_task

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/stores", tags=["stores"])


async def _get_owned_store(
    session: AsyncSession,
    *,
    store_id: uuid.UUID,
    tenant_id: uuid.UUID,
) -> Store:
    stmt = select(Store).where(Store.id == store_id, Store.tenant_id == tenant_id)
    store = (await session.execute(stmt)).scalar_one_or_none()
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Store not found.",
        )
    return store


async def _open_incidents_count(session: AsyncSession, store_id: uuid.UUID) -> int:
    stmt = select(func.count(Incident.id)).where(
        Incident.store_id == store_id,
        Incident.status == IncidentStatus.OPEN.value,
    )
    return int((await session.execute(stmt)).scalar_one() or 0)


def _serialize_run_summary(run: AuditRun) -> RunSummaryResponse:
    return RunSummaryResponse.model_validate(run).model_copy(
        update={
            "has_video_mobile": bool(run.video_mobile_key),
            "has_video_desktop": bool(run.video_desktop_key),
        }
    )


def _serialize_store(
    store: Store,
    *,
    settings: Settings,
    open_incidents_count: int = 0,
    latest_run: AuditRun | None = None,
) -> StoreResponse:
    resp = StoreResponse.model_validate(store).model_copy(
        update={
            "open_incidents_count": open_incidents_count,
            "slack_webhook_url": mask_optional_webhook(
                store.slack_webhook_url, secret_key=settings.secret_key
            ),
            "latest_run": _serialize_run_summary(latest_run) if latest_run is not None else None,
        }
    )
    return resp


def _clamp_interval_for_tenant(requested: int | None, tenant: Tenant) -> int:
    try:
        plan_enum = PlanTier(tenant.plan)
        min_allowed = PLAN_LIMITS[plan_enum][1]
        default_interval = PLAN_DEFAULT_INTERVAL_MINUTES[plan_enum]
    except ValueError:
        min_allowed = tenant.check_interval_minutes
        default_interval = tenant.check_interval_minutes
    effective_min = min(min_allowed, tenant.check_interval_minutes)
    if requested is None:
        return max(default_interval, effective_min)
    return max(requested, effective_min)


async def _run_store_audit_background(
    *,
    run_id: uuid.UUID,
    store_id: uuid.UUID,
    session_factory: async_sessionmaker[AsyncSession],
    pipeline: AuditPipeline,
) -> None:
    async with session_factory() as session:
        run = (
            await session.execute(select(AuditRun).where(AuditRun.id == run_id))
        ).scalar_one_or_none()
        store = (
            await session.execute(select(Store).where(Store.id == store_id))
        ).scalar_one_or_none()
        if run is None or store is None:
            return
        try:
            await pipeline.execute_run(
                session,
                run,
                store=store,
                require_consensus=True,
                keep_video_always=False,
            )
        except Exception as exc:  # noqa: BLE001 — background task boundary must not crash worker loop
            logger.error(
                "store_audit_background_failed",
                run_id=str(run_id),
                store_id=str(store_id),
                error=str(exc),
            )


@router.post("", response_model=StoreResponse, status_code=status.HTTP_201_CREATED)
async def create_store(
    payload: StoreCreateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> StoreResponse:
    """Register a new Shopify store for continuous monitoring (enforces SSRF, grace, & plan quota)."""
    if await enforce_grace_period_if_expired(session, tenant):
        await session.commit()
    if is_grace_period_expired(tenant):
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=(
                "La période de grâce de 7 jours après échec de paiement a expiré. "
                "Mettez à jour votre moyen de paiement via le portail Stripe pour ajouter une boutique."
            ),
        )

    # 1. Enforce plan store limit
    current_count = int(
        (
            await session.execute(
                select(func.count(Store.id)).where(Store.tenant_id == tenant.id)
            )
        ).scalar_one()
        or 0
    )
    if current_count >= tenant.max_stores:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Plan limit reached: '{tenant.plan}' allows up to {tenant.max_stores} store(s). "
                "Upgrade your plan to monitor additional storefronts."
            ),
        )

    # 2. Strict anti-SSRF validation on store URL and optional Slack webhook URL
    validated = await ssrf_guard.validate_url(payload.url)
    encrypted_slack: str | None = None
    if payload.slack_webhook_url:
        validated_slack = (await ssrf_guard.validate_url(payload.slack_webhook_url)).normalized_url
        encrypted_slack = encrypt_optional_webhook(
            validated_slack, secret_key=settings.secret_key
        )

    # 3. Prevent duplicate domain per tenant
    duplicate = (
        await session.execute(
            select(Store).where(Store.tenant_id == tenant.id, Store.domain == validated.hostname)
        )
    ).scalar_one_or_none()
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Store domain '{validated.hostname}' is already registered for this account.",
        )

    store = Store(
        tenant_id=tenant.id,
        name=payload.name.strip(),
        url=validated.normalized_url,
        domain=validated.hostname,
        check_interval_minutes=_clamp_interval_for_tenant(payload.check_interval_minutes, tenant),
        alert_email=payload.alert_email.strip().lower() if payload.alert_email else None,
        slack_webhook_url=encrypted_slack,
    )
    ensure_store_csp_token(store, settings=settings)
    session.add(store)
    await session.commit()
    await session.refresh(store)

    return _serialize_store(store, settings=settings, open_incidents_count=0)


@router.get("", response_model=StoreListResponse)
async def list_stores(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    include_latest_run: Annotated[bool, Query()] = False,
) -> StoreListResponse:
    """List all Shopify stores owned by the authenticated tenant (optional single-query latest_run)."""
    total = int(
        (
            await session.execute(
                select(func.count(Store.id)).where(Store.tenant_id == tenant.id)
            )
        ).scalar_one()
        or 0
    )

    stores = (
        (
            await session.execute(
                select(Store)
                .where(Store.tenant_id == tenant.id)
                .order_by(desc(Store.created_at))
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )

    store_ids = [s.id for s in stores]
    open_counts: dict[uuid.UUID, int] = {}
    latest_runs_by_store: dict[uuid.UUID, AuditRun] = {}
    if store_ids:
        count_rows = (
            await session.execute(
                select(Incident.store_id, func.count(Incident.id))
                .where(
                    Incident.store_id.in_(store_ids),
                    Incident.status == IncidentStatus.OPEN.value,
                )
                .group_by(Incident.store_id)
            )
        ).all()
        open_counts = {row[0]: int(row[1]) for row in count_rows if row[0] is not None}

        if include_latest_run:
            ranked_subq = (
                select(
                    AuditRun.id.label("run_id"),
                    func.row_number()
                    .over(
                        partition_by=AuditRun.store_id,
                        order_by=[AuditRun.created_at.desc(), AuditRun.id.desc()],
                    )
                    .label("rn"),
                )
                .where(AuditRun.store_id.in_(store_ids))
                .subquery()
            )
            latest_runs = (
                (
                    await session.execute(
                        select(AuditRun).join(
                            ranked_subq,
                            (AuditRun.id == ranked_subq.c.run_id) & (ranked_subq.c.rn == 1),
                        )
                    )
                )
                .scalars()
                .all()
            )
            latest_runs_by_store = {
                run.store_id: run for run in latest_runs if run.store_id is not None
            }

    items = [
        _serialize_store(
            store,
            settings=settings,
            open_incidents_count=open_counts.get(store.id, 0),
            latest_run=latest_runs_by_store.get(store.id),
        )
        for store in stores
    ]

    return StoreListResponse(items=items, total=total)


@router.get("/{store_id}", response_model=StoreResponse)
async def get_store(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> StoreResponse:
    """Fetch details for a single monitored store."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    return _serialize_store(
        store,
        settings=settings,
        open_incidents_count=await _open_incidents_count(session, store.id),
    )


@router.patch("/{store_id}", response_model=StoreResponse)
async def update_store(
    store_id: uuid.UUID,
    payload: StoreUpdateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> StoreResponse:
    """Update monitored store settings (re-validates URLs via SSRFGuard)."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)

    if payload.name is not None:
        store.name = payload.name.strip()

    if payload.url is not None:
        validated = await ssrf_guard.validate_url(payload.url)
        if validated.hostname != store.domain:
            conflict = (
                await session.execute(
                    select(Store).where(
                        Store.tenant_id == tenant.id,
                        Store.domain == validated.hostname,
                        Store.id != store.id,
                    )
                )
            ).scalar_one_or_none()
            if conflict is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Store domain '{validated.hostname}' is already registered.",
                )
        store.url = validated.normalized_url
        store.domain = validated.hostname

    if payload.is_active is not None:
        store.is_active = payload.is_active

    if payload.check_interval_minutes is not None:
        store.check_interval_minutes = _clamp_interval_for_tenant(
            payload.check_interval_minutes, tenant
        )

    if payload.alert_email is not None:
        store.alert_email = payload.alert_email.strip().lower()

    if payload.slack_webhook_url is not None:
        if payload.slack_webhook_url == "":
            store.slack_webhook_url = None
        else:
            validated_slack = (
                await ssrf_guard.validate_url(payload.slack_webhook_url)
            ).normalized_url
            store.slack_webhook_url = encrypt_optional_webhook(
                validated_slack, secret_key=settings.secret_key
            )

    store.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(store)

    return _serialize_store(
        store,
        settings=settings,
        open_incidents_count=await _open_incidents_count(session, store.id),
    )


@router.delete("/{store_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_store(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> None:
    """Delete a monitored store and cascade its runs, snapshots, and incidents."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    await session.delete(store)
    await session.commit()


@router.post(
    "/{store_id}/audit",
    response_model=PublicAuditCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_store_audit(
    store_id: uuid.UUID,
    payload: StoreAuditTriggerRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    pipeline: Annotated[AuditPipeline, Depends(get_audit_pipeline)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PublicAuditCreateResponse:
    """Trigger an on-demand audit for a monitored store (consensus + SSIM + SHA-256 diff)."""
    if payload.wait and settings.environment.strip().lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Le mode synchrone (wait=true) est désactivé en production. "
                "Lancez l'audit en mode asynchrone (wait=false) et consultez son avancement."
            ),
        )

    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)

    eligibility = await check_tenant_run_eligibility(session, tenant)
    if not eligibility.allowed:
        await session.commit()
        err_status = (
            status.HTTP_402_PAYMENT_REQUIRED
            if is_grace_period_expired(tenant)
            else status.HTTP_429_TOO_MANY_REQUESTS
        )
        raise HTTPException(
            status_code=err_status,
            detail=eligibility.reason or "Quota or billing status prevents launching this audit.",
        )

    now = datetime.now(UTC)
    expires_at = now + timedelta(days=settings.public_audit_token_ttl_days)
    run = AuditRun(
        store_id=store.id,
        tenant_id=tenant.id,
        public_token=generate_public_token(),
        trigger=RunTrigger.MANUAL.value,
        store_url=store.url,
        store_domain=store.domain,
        status="pending",
        progress_step="queued",
        progress_percent=5,
        partial_results={},
        report_payload={},
        expires_at=expires_at,
        started_at=now,
        created_at=now,
    )
    session.add(run)
    await session.commit()
    await session.refresh(run)

    if payload.wait:
        await pipeline.execute_run(
            session,
            run,
            store=store,
            require_consensus=True,
            keep_video_always=False,
        )
        await session.refresh(run)
    else:
        dispatched_to_worker = False
        if settings.taskiq_enabled:
            try:
                await execute_audit_run_task.kiq(str(run.id))
                dispatched_to_worker = True
            except Exception as exc:  # noqa: BLE001 — graceful fallback to local BackgroundTasks if Redis unavailable
                logger.warning(
                    "taskiq_store_enqueue_failed_falling_back_to_background_task",
                    run_id=str(run.id),
                    store_id=str(store.id),
                    error=str(exc),
                )

        if not dispatched_to_worker:
            session_factory: async_sessionmaker[AsyncSession] = getattr(
                request.app.state, "db_session_factory", None
            ) or get_db_manager(settings).session_factory
            background_tasks.add_task(
                _run_store_audit_background,
                run_id=run.id,
                store_id=store.id,
                session_factory=session_factory,
                pipeline=pipeline,
            )

    frontend_base = settings.frontend_url.rstrip("/")
    return PublicAuditCreateResponse(
        run_id=run.id,
        public_token=run.public_token,
        status=run.status,
        store_url=run.store_url,
        store_domain=run.store_domain,
        report_url=f"{frontend_base}/audit/{run.public_token}",
        deduplicated=False,
        expires_at=run.expires_at,
        created_at=run.created_at,
    )


@router.get("/{store_id}/runs", response_model=list[RunSummaryResponse])
async def list_store_runs(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[RunSummaryResponse]:
    """List recent audit runs for a monitored store."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    stmt = (
        select(AuditRun)
        .where(AuditRun.store_id == store.id)
        .order_by(desc(AuditRun.created_at))
        .limit(limit)
        .offset(offset)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        RunSummaryResponse.model_validate(r).model_copy(
            update={
                "has_video_mobile": bool(r.video_mobile_key),
                "has_video_desktop": bool(r.video_desktop_key),
            }
        )
        for r in rows
    ]


@router.get("/{store_id}/runs/{run_id}", response_model=PublicAuditReportResponse)
async def get_store_run_report(
    store_id: uuid.UUID,
    run_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    storage: Annotated[S3StorageClient, Depends(get_storage_client)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PublicAuditReportResponse:
    """Retrieve a full audit report scoped strictly to `tenant.id` and `store_id` (zero IDOR)."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    stmt = (
        select(AuditRun)
        .options(
            selectinload(AuditRun.script_snapshots),
            selectinload(AuditRun.incidents),
        )
        .where(AuditRun.id == run_id, AuditRun.store_id == store.id)
    )
    run = (await session.execute(stmt)).scalar_one_or_none()
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Run not found.",
        )
    return await build_audit_report_response(run, storage=storage, settings=settings)


@router.get("/{store_id}/incidents", response_model=list[IncidentResponse])
async def list_store_incidents(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    incident_status: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[IncidentResponse]:
    """List incidents recorded for a monitored store."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    stmt = select(Incident).where(Incident.store_id == store.id)
    if incident_status is not None:
        stmt = stmt.where(Incident.status == incident_status.value)
    stmt = stmt.order_by(desc(Incident.created_at)).limit(limit)
    rows = (await session.execute(stmt)).scalars().all()
    return [IncidentResponse.model_validate(i) for i in rows]


@router.patch("/{store_id}/incidents/{incident_id}", response_model=IncidentResponse)
async def update_incident_status(
    store_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentStatusUpdateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> IncidentResponse:
    """Acknowledge, reopen, or resolve a store incident."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    stmt = select(Incident).where(Incident.id == incident_id, Incident.store_id == store.id)
    incident = (await session.execute(stmt)).scalar_one_or_none()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    incident.status = payload.status.value
    now = datetime.now(UTC)
    if payload.status == IncidentStatus.RESOLVED:
        incident.resolved_at = now
    elif payload.status == IncidentStatus.OPEN:
        incident.resolved_at = None
    incident.updated_at = now

    await session.commit()
    await session.refresh(incident)
    return IncidentResponse.model_validate(incident)

"""Public instant audit endpoints: POST /api/v1/public/audit and GET /api/v1/public/audit/{token}."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.api.deps import (
    db_session_dep,
    get_audit_pipeline,
    get_ssrf_guard,
    get_storage_client,
)
from app.api.schemas import (
    DeprecatedScriptTagAppResponse,
    IncidentResponse,
    PublicAuditCreateRequest,
    PublicAuditCreateResponse,
    PublicAuditReportResponse,
    ScriptSnapshotResponse,
)
from app.api.security import generate_public_token
from app.config import Settings, get_settings
from app.db.models import AuditRun, RunTrigger
from app.db.session import get_db_manager
from app.scanner.analyzer import deduplicate_deprecated_script_tags
from app.scanner.models import (
    CapturedScript,
    IncidentType,
    ViewportProfile,
    normalize_sha256,
)
from app.scanner.ssrf_guard import SSRFGuard, classify_third_party, is_native_shopify_domain
from app.services.audit_pipeline import AuditPipeline
from app.services.storage import S3StorageClient
from app.worker.tasks import execute_audit_run_task

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/public", tags=["public-audit"])


async def _run_public_audit_background(
    *,
    run_id: uuid.UUID,
    session_factory: async_sessionmaker[AsyncSession],
    pipeline: AuditPipeline,
) -> None:
    """Execute a queued public audit in a dedicated background DB session."""
    async with session_factory() as session:
        run = (
            await session.execute(select(AuditRun).where(AuditRun.id == run_id))
        ).scalar_one_or_none()
        if run is None:
            return
        try:
            await pipeline.execute_run(
                session,
                run,
                store=None,
                require_consensus=False,
                keep_video_always=True,
            )
        except Exception as exc:  # noqa: BLE001 — background task boundary must not crash worker loop
            logger.error("public_audit_background_failed", run_id=str(run_id), error=str(exc))


@router.post(
    "/audit",
    response_model=PublicAuditCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_public_audit(
    payload: PublicAuditCreateRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    pipeline: Annotated[AuditPipeline, Depends(get_audit_pipeline)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PublicAuditCreateResponse:
    """Validate a Shopify store URL against SSRF rules and start an instant public audit."""
    # Strict pre-connection anti-SSRF validation BEFORE persisting or launching Chromium
    validated = await ssrf_guard.validate_url(payload.store_url)

    public_token = generate_public_token()
    now = datetime.now(UTC)
    run = AuditRun(
        store_id=None,
        tenant_id=None,
        public_token=public_token,
        trigger=RunTrigger.PUBLIC_AUDIT.value,
        store_url=validated.normalized_url,
        store_domain=validated.hostname,
        status="pending",
        report_payload={},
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
            store=None,
            require_consensus=False,
            keep_video_always=True,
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
                    "taskiq_enqueue_failed_falling_back_to_background_task",
                    run_id=str(run.id),
                    error=str(exc),
                )

        if not dispatched_to_worker:
            session_factory: async_sessionmaker[AsyncSession] = getattr(
                request.app.state, "db_session_factory", None
            ) or get_db_manager(settings).session_factory
            background_tasks.add_task(
                _run_public_audit_background,
                run_id=run.id,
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
        created_at=run.created_at,
    )


@router.get("/audit/{token}", response_model=PublicAuditReportResponse)
async def get_public_audit(
    token: str,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    storage: Annotated[S3StorageClient, Depends(get_storage_client)],
) -> PublicAuditReportResponse:
    """Retrieve a shareable public audit report by its token (`/audit/[token]`)."""
    stmt = (
        select(AuditRun)
        .options(
            selectinload(AuditRun.script_snapshots),
            selectinload(AuditRun.incidents),
        )
        .where(AuditRun.public_token == token)
    )
    run = (await session.execute(stmt)).scalar_one_or_none()
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Public audit report not found.",
        )

    def _public_url(key: str | None) -> str | None:
        return storage.get_public_url(key) if key else None

    scripts: list[ScriptSnapshotResponse] = []
    captured_for_dedup: list[CapturedScript] = []
    hash_changed_urls: set[str] = set()

    for snap in run.script_snapshots:
        validated_snap = ScriptSnapshotResponse.model_validate(snap)
        native_shopify = is_native_shopify_domain(validated_snap.hostname or validated_snap.url)
        third_party = (
            False
            if native_shopify
            else classify_third_party(validated_snap.url, run.store_domain)
        )
        clean_sha = normalize_sha256(
            validated_snap.sha256,
            size_bytes=validated_snap.size_bytes if validated_snap.sha256 else None,
        )
        # Preserve explicit non-EMPTY hashes if size_bytes wasn't populated in synthetic fixtures
        if validated_snap.sha256 and clean_sha is None and validated_snap.size_bytes == 0:
            clean_sha = normalize_sha256(validated_snap.sha256)

        is_tag_2027 = bool(validated_snap.is_script_tag_2027 and third_party and not native_shopify)
        is_broken = bool(validated_snap.is_broken and third_party and bool(validated_snap.url))

        sanitized_snap = validated_snap.model_copy(
            update={
                "sha256": clean_sha,
                "is_third_party": third_party,
                "is_script_tag_2027": is_tag_2027,
                "shop_param": validated_snap.shop_param if is_tag_2027 else None,
                "is_broken": is_broken,
            }
        )
        scripts.append(sanitized_snap)

        if sanitized_snap.hash_changed:
            hash_changed_urls.add(sanitized_snap.url)

        if is_tag_2027:
            vp_enum = (
                ViewportProfile.DESKTOP
                if sanitized_snap.viewport == ViewportProfile.DESKTOP.value
                else ViewportProfile.MOBILE
            )
            captured_for_dedup.append(
                CapturedScript(
                    url=sanitized_snap.url,
                    hostname=sanitized_snap.hostname,
                    status_code=sanitized_snap.status_code,
                    sha256=sanitized_snap.sha256,
                    size_bytes=sanitized_snap.size_bytes,
                    is_third_party=True,
                    is_script_tag_2027=True,
                    shop_param=sanitized_snap.shop_param,
                    is_broken=sanitized_snap.is_broken,
                    app_name=sanitized_snap.app_name,
                    app_category=sanitized_snap.app_category,
                    migration_hint=sanitized_snap.migration_hint,
                    viewport=vp_enum,
                )
            )

    deprecated_2027 = [s for s in scripts if s.is_script_tag_2027]
    dedup_apps = deduplicate_deprecated_script_tags(
        captured_for_dedup,
        store_domain=run.store_domain,
        hash_changed_urls=hash_changed_urls,
    )
    deprecated_app_responses = [
        DeprecatedScriptTagAppResponse(
            group_key=app.group_key,
            app_name=app.app_name,
            root_domain=app.root_domain,
            app_category=app.app_category,
            hostnames=app.hostnames,
            script_urls=app.script_urls,
            scripts_count=app.scripts_count,
            viewports=[vp.value for vp in app.viewports],
            sha256=app.sha256,
            hash_changed=app.hash_changed,
            shop_param=app.shop_param,
            migration_hint=app.migration_hint,
        )
        for app in dedup_apps
    ]

    broken = [s for s in scripts if s.is_broken and s.is_third_party]
    raw_incidents = [IncidentResponse.model_validate(i) for i in run.incidents]
    incidents = [
        inc
        for inc in raw_incidents
        if not (
            inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT.value
            and not broken
        )
        and not (
            inc.incident_type == IncidentType.SCRIPT_TAG_2027_DEPRECATED.value
            and not deprecated_app_responses
        )
    ]

    payload_dict = run.report_payload or {}
    hijack_target_host = payload_dict.get("hijack_target_host")
    if not isinstance(hijack_target_host, str) or not hijack_target_host:
        hijack_target_host = None

    return PublicAuditReportResponse(
        run_id=run.id,
        public_token=run.public_token,
        trigger=run.trigger,
        status=run.status,
        store_url=run.store_url,
        store_domain=run.store_domain,
        product_used_url=run.product_used_url,
        duration_ms=run.duration_ms,
        checkout_hijack_detected=run.checkout_hijack_detected,
        hijack_target_host=hijack_target_host,
        duplicate_jquery_detected=run.duplicate_jquery_detected,
        deprecated_script_tags_count=len(deprecated_app_responses),
        deprecated_script_tags_files_count=len(deprecated_2027),
        broken_scripts_count=len(broken),
        js_errors_count=run.js_errors_count,
        incidents_count=len(incidents),
        consensus_retested=run.consensus_retested,
        consensus_confirmed=run.consensus_confirmed,
        mobile_ssim_score=run.mobile_ssim_score,
        desktop_ssim_score=run.desktop_ssim_score,
        visual_anomaly_detected=run.visual_anomaly_detected,
        video_mobile_url=_public_url(run.video_mobile_key),
        video_desktop_url=_public_url(run.video_desktop_key),
        screenshot_mobile_url=_public_url(run.screenshot_mobile_key),
        screenshot_desktop_url=_public_url(run.screenshot_desktop_key),
        diff_mobile_url=_public_url(run.diff_mobile_key),
        diff_desktop_url=_public_url(run.diff_desktop_key),
        deprecated_script_tags=deprecated_2027,
        deprecated_script_tag_apps=deprecated_app_responses,
        broken_scripts=broken,
        scripts=scripts,
        incidents=incidents,
        ai_diagnosis=run.ai_diagnosis,
        report_payload=payload_dict,
        error_message=run.error_message,
        started_at=run.started_at,
        finished_at=run.finished_at,
        created_at=run.created_at,
    )

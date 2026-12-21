"""Authenticated project-scoped CSP monitoring, triage, alert destinations, and GitHub PR endpoints."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import encrypt_secret, mask_webhook_url
from app.api.csp_schemas import (
    AlertDestinationCreateRequest,
    AlertDestinationResponse,
    AlertDestinationTestResponse,
    AlertDestinationUpdateRequest,
    CspCollectorIngestResponse,
    CspCoverageDetailResponse,
    CspCoverageSummaryResponse,
    CspDirectiveDiffResponse,
    CspFindingResponse,
    CspObservedPageResponse,
    CspOverviewResponse,
    CspPatchAdditionResponse,
    CspPatchManualActionResponse,
    CspPatchSuggestionResponse,
    CspPrCheckRequest,
    CspPrCheckResponse,
    CspSettingsUpdateRequest,
    CspViolationGroupResponse,
    CspViolationListResponse,
    CspViolationTriageUpdateRequest,
    GitHubIntegrationResponse,
    GitHubIntegrationUpsertRequest,
    PlatformSnippetResponse,
)
from app.api.deps import (
    db_session_dep,
    get_current_tenant,
    get_ssrf_guard,
    get_team_alert_service,
)
from app.config import Settings, get_settings
from app.db.csp_models import (
    AlertDestination,
    CspObservedPage,
    CspTriageStatus,
    CspViolationGroup,
    GitHubIntegration,
)
from app.db.models import Store, Tenant
from app.scanner.ssrf_guard import SSRFGuard
from app.services.csp_analyzer import analyze_csp_change
from app.services.csp_collector import (
    build_collector_url,
    ensure_store_csp_token,
    ingest_csp_reports,
)
from app.services.csp_patch_suggester import (
    build_csp_patch_suggestion,
    fetch_live_csp_headers,
)
from app.services.deploy_snippets import build_csp_setup_snippets
from app.services.team_alerts import TeamAlertService

router = APIRouter(prefix="/api/v1/stores", tags=["csp"])

_GROUPING_RULE_LABEL = (
    "directive effective + ressource bloquée normalisée (sans query/fragment) + mode (enforce/report) + domaine"
)
_COVERAGE_DISCLAIMER = (
    "Les rapports CSP reflètent uniquement les violations observées dans le trafic réel pour la politique "
    "active. Ils ne constituent pas un inventaire exhaustif de toutes les pages ni de toutes les ressources du site."
)


async def _get_owned_store(
    session: AsyncSession, *, store_id: uuid.UUID, tenant_id: uuid.UUID
) -> Store:
    stmt = select(Store).where(Store.id == store_id, Store.tenant_id == tenant_id)
    store = (await session.execute(stmt)).scalar_one_or_none()
    if store is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Store not found.")
    return store


def _to_destination_response(dest: AlertDestination) -> AlertDestinationResponse:
    return AlertDestinationResponse(
        id=dest.id,
        store_id=dest.store_id,
        channel=dest.channel,
        name=dest.name,
        target_host=dest.target_host,
        target_hint=dest.target_hint,
        has_signing_secret=bool(dest.signing_secret_encrypted),
        is_enabled=dest.is_enabled,
        min_occurrences=dest.min_occurrences,
        cooldown_minutes=dest.cooldown_minutes,
        last_sent_at=dest.last_sent_at,
        last_status=dest.last_status,
        last_error=dest.last_error,
        last_reason=dest.last_reason,
        created_at=dest.created_at,
        updated_at=dest.updated_at,
    )


def _api_base_from_request(request: Request, settings: Settings) -> str:
    if settings.public_api_url:
        return settings.public_api_url.rstrip("/")
    return str(request.base_url).rstrip("/")


async def _build_coverage_summary(
    session: AsyncSession, *, store: Store
) -> CspCoverageSummaryResponse:
    pages_count = int(
        (
            await session.execute(
                select(func.count(CspObservedPage.id)).where(CspObservedPage.store_id == store.id)
            )
        ).scalar_one()
        or 0
    )
    return CspCoverageSummaryResponse(
        observed_pages_count=pages_count,
        csp_reports_total=int(store.csp_total_reports_received or 0),
        last_csp_report_at=store.csp_last_report_at,
        last_synthetic_scan_status=store.last_status,
        last_synthetic_scan_at=store.last_checked_at,
        coverage_disclaimer=_COVERAGE_DISCLAIMER,
    )


async def _build_overview(
    session: AsyncSession,
    *,
    store: Store,
    request: Request,
    settings: Settings,
    force_rotate: bool = False,
) -> CspOverviewResponse:
    had_token = bool(store.csp_ingest_token_hash and store.csp_ingest_token_encrypted)
    token = ensure_store_csp_token(store, settings=settings, force_rotate=force_rotate)
    if force_rotate or not had_token:
        store.updated_at = datetime.now(UTC)
        await session.commit()
        await session.refresh(store)

    api_base = _api_base_from_request(request, settings)
    collector_url = build_collector_url(token, settings=settings, request_base_url=api_base)

    total_groups = int(
        (
            await session.execute(
                select(func.count(CspViolationGroup.id)).where(
                    CspViolationGroup.store_id == store.id
                )
            )
        ).scalar_one()
        or 0
    )
    open_groups = int(
        (
            await session.execute(
                select(func.count(CspViolationGroup.id)).where(
                    CspViolationGroup.store_id == store.id,
                    CspViolationGroup.status.in_(
                        [CspTriageStatus.NEW.value, CspTriageStatus.INVESTIGATING.value]
                    ),
                )
            )
        ).scalar_one()
        or 0
    )
    cutoff_24h = datetime.now(UTC) - timedelta(hours=24)
    active_24h = int(
        (
            await session.execute(
                select(func.count(CspViolationGroup.id)).where(
                    CspViolationGroup.store_id == store.id,
                    CspViolationGroup.last_seen_at >= cutoff_24h,
                )
            )
        ).scalar_one()
        or 0
    )
    coverage = await _build_coverage_summary(session, store=store)
    snippets = build_csp_setup_snippets(
        collector_url=collector_url,
        store_id=str(store.id),
        domain=store.domain,
        api_base_url=api_base,
    )

    return CspOverviewResponse(
        store_id=store.id,
        store_name=store.name,
        domain=store.domain,
        collector_url=collector_url,
        grouping_rule=_GROUPING_RULE_LABEL,
        csp_alert_threshold=int(store.csp_alert_threshold or 1),
        csp_alert_cooldown_minutes=int(store.csp_alert_cooldown_minutes or 60),
        total_reports_received=int(store.csp_total_reports_received or 0),
        total_groups=total_groups,
        open_groups=open_groups,
        active_last_24h=active_24h,
        coverage=coverage,
        snippets=[
            PlatformSnippetResponse(
                platform=s.platform,
                title=s.title,
                filename=s.filename,
                language=s.language,
                description=s.description,
                code=s.code,
            )
            for s in snippets
        ],
    )


@router.get("/{store_id}/csp/overview", response_model=CspOverviewResponse)
async def get_csp_overview(
    store_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspOverviewResponse:
    """Return project CSP collector URL, setup/deploy snippets, KPIs, and honest coverage summary."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    return await _build_overview(session, store=store, request=request, settings=settings)


@router.post("/{store_id}/csp/rotate-token", response_model=CspOverviewResponse)
async def rotate_csp_collector_token(
    store_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspOverviewResponse:
    """Rotate the project's CSP collector secret token (immediately invalidating the old URL)."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    return await _build_overview(
        session, store=store, request=request, settings=settings, force_rotate=True
    )


@router.post(
    "/{store_id}/csp/test-violation",
    response_model=CspCollectorIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def send_test_csp_violation(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> CspCollectorIngestResponse:
    """Inject a synthetic test CSP violation for guided onboarding verification."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    sample_payload = json.dumps(
        {
            "csp-report": {
                "document-uri": f"{store.url.rstrip('/')}/checkout",
                "violated-directive": "script-src 'self'",
                "effective-directive": "script-src",
                "blocked-uri": "https://cdn.example-widget.test/demo-tracker.js",
                "source-file": f"{store.url.rstrip('/')}/assets/theme.js",
                "line-number": 12,
                "column-number": 4,
                "disposition": "report",
            }
        }
    ).encode("utf-8")
    ingest_res = await ingest_csp_reports(
        session,
        store=store,
        raw_body=sample_payload,
        max_reports=1,
    )
    await session.commit()
    return CspCollectorIngestResponse(
        accepted=ingest_res.accepted,
        malformed=ingest_res.malformed,
        ignored=ingest_res.ignored,
        truncated=ingest_res.truncated,
        new_groups=ingest_res.new_groups,
    )


@router.patch("/{store_id}/csp/settings", response_model=CspOverviewResponse)
async def update_csp_settings(
    store_id: uuid.UUID,
    payload: CspSettingsUpdateRequest,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspOverviewResponse:
    """Update project-level CSP alert occurrence threshold and silence window."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    if payload.csp_alert_threshold is not None:
        store.csp_alert_threshold = payload.csp_alert_threshold
    if payload.csp_alert_cooldown_minutes is not None:
        store.csp_alert_cooldown_minutes = payload.csp_alert_cooldown_minutes
    store.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(store)
    return await _build_overview(session, store=store, request=request, settings=settings)


@router.get("/{store_id}/csp/violations", response_model=CspViolationListResponse)
async def list_csp_violations(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    triage_status: Annotated[CspTriageStatus | None, Query(alias="status")] = None,
    directive: Annotated[str | None, Query(max_length=64)] = None,
    disposition: Annotated[str | None, Query(max_length=16)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CspViolationListResponse:
    """List grouped CSP violations for a project with directive, status, disposition, and search filters."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)

    base_cond = [CspViolationGroup.store_id == store.id]
    if triage_status is not None:
        base_cond.append(CspViolationGroup.status == triage_status.value)
    if directive and directive.strip():
        base_cond.append(CspViolationGroup.effective_directive == directive.strip().lower())
    if disposition and disposition.strip():
        base_cond.append(CspViolationGroup.disposition == disposition.strip().lower())
    if search and search.strip():
        like_term = f"%{search.strip()}%"
        base_cond.append(
            or_(
                CspViolationGroup.blocked_resource.ilike(like_term),
                CspViolationGroup.effective_directive.ilike(like_term),
                CspViolationGroup.sample_document_path.ilike(like_term),
                CspViolationGroup.sample_source_file.ilike(like_term),
            )
        )

    total = int(
        (
            await session.execute(select(func.count(CspViolationGroup.id)).where(*base_cond))
        ).scalar_one()
        or 0
    )
    rows = (
        (
            await session.execute(
                select(CspViolationGroup)
                .where(*base_cond)
                .order_by(desc(CspViolationGroup.last_seen_at))
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    directive_rows = (
        (
            await session.execute(
                select(CspViolationGroup.effective_directive)
                .where(CspViolationGroup.store_id == store.id)
                .distinct()
                .order_by(CspViolationGroup.effective_directive)
            )
        )
        .scalars()
        .all()
    )
    return CspViolationListResponse(
        items=[CspViolationGroupResponse.model_validate(r) for r in rows],
        total=total,
        directives=list(directive_rows),
    )


@router.patch("/{store_id}/csp/violations/{group_id}", response_model=CspViolationGroupResponse)
async def update_csp_violation_triage(
    store_id: uuid.UUID,
    group_id: uuid.UUID,
    payload: CspViolationTriageUpdateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> CspViolationGroupResponse:
    """Update triage status (`new`, `investigating`, `expected`, `resolved`, `ignored`) and notes."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    group = (
        await session.execute(
            select(CspViolationGroup).where(
                CspViolationGroup.id == group_id,
                CspViolationGroup.store_id == store.id,
            )
        )
    ).scalar_one_or_none()
    if group is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="CSP violation group not found."
        )

    if payload.status is not None:
        group.status = payload.status.value
    if payload.triage_notes is not None:
        group.triage_notes = payload.triage_notes.strip() or None
    group.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(group)
    return CspViolationGroupResponse.model_validate(group)


@router.get("/{store_id}/csp/coverage", response_model=CspCoverageDetailResponse)
async def get_csp_coverage(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> CspCoverageDetailResponse:
    """List distinct pages observed via CSP telemetry alongside synthetic scan status."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    summary = await _build_coverage_summary(session, store=store)
    pages = (
        (
            await session.execute(
                select(CspObservedPage)
                .where(CspObservedPage.store_id == store.id)
                .order_by(desc(CspObservedPage.last_seen_at))
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return CspCoverageDetailResponse(
        summary=summary,
        pages=[CspObservedPageResponse.model_validate(p) for p in pages],
    )


# ---------------------------------------------------------------------------
# Team Alert Destinations (Slack, Teams, Generic Webhook)
# ---------------------------------------------------------------------------
@router.get("/{store_id}/alert-destinations", response_model=list[AlertDestinationResponse])
async def list_alert_destinations(
    store_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> list[AlertDestinationResponse]:
    """List per-project team alert destinations (with masked URLs and zero plaintext secrets)."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    rows = (
        (
            await session.execute(
                select(AlertDestination)
                .where(AlertDestination.store_id == store.id)
                .order_by(desc(AlertDestination.created_at))
            )
        )
        .scalars()
        .all()
    )
    return [_to_destination_response(d) for d in rows]


@router.post(
    "/{store_id}/alert-destinations",
    response_model=AlertDestinationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_alert_destination(
    store_id: uuid.UUID,
    payload: AlertDestinationCreateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AlertDestinationResponse:
    """Create an SSRF-validated, encrypted Slack, Microsoft Teams, or Generic Webhook destination."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    validated = await ssrf_guard.validate_url(payload.target_url)
    host, hint = mask_webhook_url(validated.normalized_url)

    signing_enc: str | None = None
    if payload.signing_secret and payload.signing_secret.strip():
        signing_enc = encrypt_secret(
            payload.signing_secret.strip(), secret_key=settings.secret_key
        )

    dest = AlertDestination(
        store_id=store.id,
        tenant_id=tenant.id,
        channel=payload.channel.value,
        name=payload.name.strip(),
        target_url_encrypted=encrypt_secret(
            validated.normalized_url, secret_key=settings.secret_key
        ),
        target_host=host,
        target_hint=hint,
        signing_secret_encrypted=signing_enc,
        is_enabled=payload.is_enabled,
        min_occurrences=payload.min_occurrences,
        cooldown_minutes=payload.cooldown_minutes,
    )
    session.add(dest)
    await session.commit()
    await session.refresh(dest)
    return _to_destination_response(dest)


@router.patch(
    "/{store_id}/alert-destinations/{destination_id}",
    response_model=AlertDestinationResponse,
)
async def update_alert_destination(
    store_id: uuid.UUID,
    destination_id: uuid.UUID,
    payload: AlertDestinationUpdateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AlertDestinationResponse:
    """Update destination settings, target URL, or signing secret."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    dest = (
        await session.execute(
            select(AlertDestination).where(
                AlertDestination.id == destination_id,
                AlertDestination.store_id == store.id,
            )
        )
    ).scalar_one_or_none()
    if dest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert destination not found."
        )

    if payload.name is not None:
        dest.name = payload.name.strip()
    if payload.target_url is not None:
        validated = await ssrf_guard.validate_url(payload.target_url)
        host, hint = mask_webhook_url(validated.normalized_url)
        dest.target_url_encrypted = encrypt_secret(
            validated.normalized_url, secret_key=settings.secret_key
        )
        dest.target_host = host
        dest.target_hint = hint
    if payload.signing_secret is not None:
        clean_sec = payload.signing_secret.strip()
        dest.signing_secret_encrypted = (
            encrypt_secret(clean_sec, secret_key=settings.secret_key) if clean_sec else None
        )
    if payload.is_enabled is not None:
        dest.is_enabled = payload.is_enabled
    if payload.min_occurrences is not None:
        dest.min_occurrences = payload.min_occurrences
    if payload.cooldown_minutes is not None:
        dest.cooldown_minutes = payload.cooldown_minutes

    dest.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(dest)
    return _to_destination_response(dest)


@router.delete(
    "/{store_id}/alert-destinations/{destination_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_alert_destination(
    store_id: uuid.UUID,
    destination_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> None:
    """Delete a project alert destination."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    dest = (
        await session.execute(
            select(AlertDestination).where(
                AlertDestination.id == destination_id,
                AlertDestination.store_id == store.id,
            )
        )
    ).scalar_one_or_none()
    if dest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert destination not found."
        )
    await session.delete(dest)
    await session.commit()


@router.post(
    "/{store_id}/alert-destinations/{destination_id}/test",
    response_model=AlertDestinationTestResponse,
)
async def test_alert_destination(
    store_id: uuid.UUID,
    destination_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    alert_service: Annotated[TeamAlertService, Depends(get_team_alert_service)],
) -> AlertDestinationTestResponse:
    """Send a real test notification to a configured Slack, Teams, or Webhook destination."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    dest = (
        await session.execute(
            select(AlertDestination).where(
                AlertDestination.id == destination_id,
                AlertDestination.store_id == store.id,
            )
        )
    ).scalar_one_or_none()
    if dest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert destination not found."
        )

    outcome = await alert_service.send_test_alert(dest=dest, store=store)
    await session.commit()
    return AlertDestinationTestResponse(
        destination_id=dest.id,
        channel=outcome.channel,
        status=outcome.status,
        reason=outcome.reason,
        http_status=outcome.http_status,
        error=outcome.error,
    )


# ---------------------------------------------------------------------------
# GitHub Integration & Concrete CSP PR Check
# ---------------------------------------------------------------------------
@router.get("/{store_id}/github", response_model=GitHubIntegrationResponse)
async def get_github_integration(
    store_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> GitHubIntegrationResponse:
    """Return GitHub PR check configuration for a project (webhook secret never exposed)."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    integration = (
        await session.execute(
            select(GitHubIntegration).where(GitHubIntegration.store_id == store.id)
        )
    ).scalar_one_or_none()
    webhook_url = f"{_api_base_from_request(request, settings)}/api/v1/integrations/github/webhook"

    if integration is None:
        return GitHubIntegrationResponse(
            store_id=store.id,
            configured=False,
            webhook_url=webhook_url,
            github_token_configured=bool((settings.github_token or "").strip()),
        )

    return GitHubIntegrationResponse(
        store_id=store.id,
        configured=True,
        repository=integration.repository,
        default_branch=integration.default_branch,
        monitored_paths=list(integration.monitored_paths or []),
        has_webhook_secret=bool(integration.webhook_secret_encrypted),
        is_enabled=integration.is_enabled,
        webhook_url=webhook_url,
        github_token_configured=bool((settings.github_token or "").strip()),
        last_pr_number=integration.last_pr_number,
        last_pr_status=integration.last_pr_status,
        last_pr_summary=integration.last_pr_summary,
        last_checked_at=integration.last_checked_at,
    )


@router.put("/{store_id}/github", response_model=GitHubIntegrationResponse)
async def upsert_github_integration(
    store_id: uuid.UUID,
    payload: GitHubIntegrationUpsertRequest,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> GitHubIntegrationResponse:
    """Create or update GitHub repository configuration for CSP pull request checks."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    integration = (
        await session.execute(
            select(GitHubIntegration).where(GitHubIntegration.store_id == store.id)
        )
    ).scalar_one_or_none()
    now = datetime.now(UTC)

    secret_enc: str | None = None
    if payload.webhook_secret is not None:
        clean_sec = payload.webhook_secret.strip()
        secret_enc = encrypt_secret(clean_sec, secret_key=settings.secret_key) if clean_sec else None

    if integration is None:
        integration = GitHubIntegration(
            store_id=store.id,
            tenant_id=tenant.id,
            repository=payload.repository.strip(),
            default_branch=payload.default_branch.strip(),
            monitored_paths=[p.strip() for p in payload.monitored_paths if p.strip()],
            webhook_secret_encrypted=secret_enc,
            is_enabled=payload.is_enabled,
            created_at=now,
            updated_at=now,
        )
        session.add(integration)
    else:
        integration.repository = payload.repository.strip()
        integration.default_branch = payload.default_branch.strip()
        integration.monitored_paths = [p.strip() for p in payload.monitored_paths if p.strip()]
        if payload.webhook_secret is not None:
            integration.webhook_secret_encrypted = secret_enc
        integration.is_enabled = payload.is_enabled
        integration.updated_at = now

    await session.commit()
    await session.refresh(integration)
    webhook_url = f"{_api_base_from_request(request, settings)}/api/v1/integrations/github/webhook"
    return GitHubIntegrationResponse(
        store_id=store.id,
        configured=True,
        repository=integration.repository,
        default_branch=integration.default_branch,
        monitored_paths=list(integration.monitored_paths or []),
        has_webhook_secret=bool(integration.webhook_secret_encrypted),
        is_enabled=integration.is_enabled,
        webhook_url=webhook_url,
        github_token_configured=bool((settings.github_token or "").strip()),
        last_pr_number=integration.last_pr_number,
        last_pr_status=integration.last_pr_status,
        last_pr_summary=integration.last_pr_summary,
        last_checked_at=integration.last_checked_at,
    )


@router.post("/{store_id}/csp/pr-check", response_model=CspPrCheckResponse)
async def run_csp_pr_check(
    store_id: uuid.UUID,
    payload: CspPrCheckRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> CspPrCheckResponse:
    """Evaluate a CSP policy diff (raw policies or git unified diff) and return a PR check report."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    if not any((payload.base_policy, payload.head_policy, payload.diff_text)):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Fournissez base_policy/head_policy ou diff_text pour analyser le changement CSP.",
        )

    analysis = analyze_csp_change(
        base_policy=payload.base_policy,
        head_policy=payload.head_policy,
        diff_text=payload.diff_text,
    )

    integration = (
        await session.execute(
            select(GitHubIntegration).where(GitHubIntegration.store_id == store.id)
        )
    ).scalar_one_or_none()
    if integration is not None:
        now = datetime.now(UTC)
        if payload.pr_number is not None:
            integration.last_pr_number = payload.pr_number
        integration.last_pr_status = analysis.verdict
        integration.last_pr_summary = analysis.summary
        integration.last_checked_at = now
        integration.updated_at = now
        await session.commit()

    return CspPrCheckResponse(
        verdict=analysis.verdict,
        summary=analysis.summary,
        base_directives_count=analysis.base_directives_count,
        head_directives_count=analysis.head_directives_count,
        directive_changes=[
            CspDirectiveDiffResponse(
                directive=c.directive,
                status=c.status,
                added_sources=c.added_sources,
                removed_sources=c.removed_sources,
            )
            for c in analysis.directive_changes
        ],
        findings=[
            CspFindingResponse(
                rule_id=f.rule_id,
                severity=f.severity,
                directive=f.directive,
                title=f.title,
                detail=f.detail,
                recommendation=f.recommendation,
            )
            for f in analysis.findings
        ],
        markdown_comment=analysis.markdown_comment,
    )


async def _build_patch_response(
    session: AsyncSession,
    *,
    store: Store,
    request: Request,
    settings: Settings,
) -> CspPatchSuggestionResponse:
    had_token = bool(store.csp_ingest_token_hash and store.csp_ingest_token_encrypted)
    token = ensure_store_csp_token(store, settings=settings)
    if not had_token:
        store.updated_at = datetime.now(UTC)
        await session.commit()
        await session.refresh(store)

    api_base = _api_base_from_request(request, settings)
    collector_url = build_collector_url(token, settings=settings, request_base_url=api_base)
    groups = (
        (
            await session.execute(
                select(CspViolationGroup)
                .where(CspViolationGroup.store_id == store.id)
                .order_by(desc(CspViolationGroup.occurrences_count))
                .limit(200)
            )
        )
        .scalars()
        .all()
    )
    suggestion = build_csp_patch_suggestion(
        store=store, groups=list(groups), collector_url=collector_url
    )
    analysis_resp: CspPrCheckResponse | None = None
    if suggestion.analysis is not None:
        analysis_resp = CspPrCheckResponse(
            verdict=suggestion.analysis.verdict,
            summary=suggestion.analysis.summary,
            base_directives_count=suggestion.analysis.base_directives_count,
            head_directives_count=suggestion.analysis.head_directives_count,
            directive_changes=[
                CspDirectiveDiffResponse(
                    directive=c.directive,
                    status=c.status,
                    added_sources=c.added_sources,
                    removed_sources=c.removed_sources,
                )
                for c in suggestion.analysis.directive_changes
            ],
            findings=[
                CspFindingResponse(
                    rule_id=f.rule_id,
                    severity=f.severity,
                    directive=f.directive,
                    title=f.title,
                    detail=f.detail,
                    recommendation=f.recommendation,
                )
                for f in suggestion.analysis.findings
            ],
            markdown_comment=suggestion.analysis.markdown_comment,
        )

    return CspPatchSuggestionResponse(
        store_id=store.id,
        domain=store.domain,
        observed_mode=suggestion.observed_mode,
        enforce_header=suggestion.enforce_header,
        report_only_header=suggestion.report_only_header,
        reporting_endpoints=suggestion.reporting_endpoints,
        captured_at=suggestion.captured_at,
        base_policy=suggestion.base_policy,
        suggested_policy=suggestion.suggested_policy,
        has_changes=suggestion.has_changes,
        active_violations_considered=suggestion.active_violations_considered,
        already_covered_count=suggestion.already_covered_count,
        proposed_additions=[
            CspPatchAdditionResponse(
                directive=a.directive,
                source_to_add=a.source_to_add,
                violation_group_id=a.violation_group_id,
                occurrences_count=a.occurrences_count,
                reason=a.reason,
            )
            for a in suggestion.proposed_additions
        ],
        manual_actions=[
            CspPatchManualActionResponse(
                directive=m.directive,
                blocked_resource=m.blocked_resource,
                violation_group_id=m.violation_group_id,
                occurrences_count=m.occurrences_count,
                recommendation=m.recommendation,
            )
            for m in suggestion.manual_actions
        ],
        unified_diff=suggestion.unified_diff,
        analysis=analysis_resp,
        pr_markdown=suggestion.pr_markdown,
    )


@router.get("/{store_id}/csp/patch-suggestion", response_model=CspPatchSuggestionResponse)
async def get_csp_patch_suggestion(
    store_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspPatchSuggestionResponse:
    """Cross-reference observed live production CSP headers with active violations and propose a minimal PR patch."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    return await _build_patch_response(session, store=store, request=request, settings=settings)


@router.post("/{store_id}/csp/fetch-policy", response_model=CspPatchSuggestionResponse)
async def fetch_live_csp_policy(
    store_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspPatchSuggestionResponse:
    """Capture live production CSP headers via SSRF-guarded HTTPS GET and refresh minimal patch suggestions."""
    store = await _get_owned_store(session, store_id=store_id, tenant_id=tenant.id)
    try:
        observed = await fetch_live_csp_headers(store.url, ssrf_guard=ssrf_guard)
    except Exception as exc:
        from app.scanner.ssrf_guard import SSRFBlockedError

        if isinstance(exc, SSRFBlockedError):
            raise
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Impossible de récupérer les en-têtes CSP en production : {exc}",
        ) from exc

    store.observed_csp_header = observed.enforce_header
    store.observed_csp_report_only_header = observed.report_only_header
    store.observed_reporting_endpoints = observed.reporting_endpoints
    store.observed_csp_captured_at = observed.captured_at
    store.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(store)
    return await _build_patch_response(session, store=store, request=request, settings=settings)

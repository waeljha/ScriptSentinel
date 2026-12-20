"""Public instant audit endpoints: POST /api/v1/public/audit and GET /api/v1/public/audit/{token}."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.api.deps import (
    db_session_dep,
    get_audit_pipeline,
    get_optional_tenant,
    get_public_audit_guard,
    get_ssrf_guard,
    get_storage_client,
)
from app.api.schemas import (
    AiBotAccessStatus,
    AiBotName,
    AiReadinessResult,
    AuditProgressStep,
    DeprecatedScriptTagAppResponse,
    IncidentResponse,
    PublicAuditCreateRequest,
    PublicAuditCreateResponse,
    PublicAuditPartialResults,
    PublicAuditReportResponse,
    ScriptSnapshotResponse,
)
from app.api.security import generate_public_token
from app.config import Settings, get_settings
from app.db.models import AuditRun, RunTrigger, Tenant
from app.db.session import get_db_manager
from app.scanner.analyzer import deduplicate_deprecated_script_tags
from app.scanner.models import (
    CapturedScript,
    IncidentType,
    ScanStatus,
    ViewportProfile,
    normalize_sha256,
)
from app.scanner.ssrf_guard import SSRFGuard, classify_third_party, is_native_shopify_domain
from app.services.audit_pipeline import AuditPipeline
from app.services.public_audit_guard import (
    PublicAuditGuard,
    extract_client_ip,
    is_public_audit_expired,
)
from app.services.storage import S3StorageClient
from app.worker.tasks import execute_audit_run_task

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/public", tags=["public-audit"])

_PROGRESS_STEP_ALIASES: dict[str, AuditProgressStep] = {
    "queued": "queued",
    "product_discovery": "product_discovery",
    "mobile_scan": "mobile_scan",
    "running_mobile_checkout": "mobile_scan",
    "desktop_scan": "desktop_scan",
    "analysis": "analysis",
    "complete": "complete",
    "completed": "complete",
    "failed": "failed",
}
_AI_BOT_NAMES: tuple[AiBotName, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "PerplexityBot",
    "Google-Extended",
)
_VALID_BOT_STATUSES: frozenset[str] = frozenset({"allowed", "disallowed", "unspecified", "unknown"})
_STRUCTURED_DATA_TYPES: tuple[str, ...] = ("Product", "Offer", "AggregateRating", "BreadcrumbList")


def _normalize_progress_step(raw_step: str | None, *, default: AuditProgressStep) -> AuditProgressStep:
    if not raw_step:
        return default
    return _PROGRESS_STEP_ALIASES.get(raw_step, default)


def _coerce_ai_readiness(raw: object) -> AiReadinessResult | None:
    """Convert raw `ai_readiness.py` JSONB payload into typed `AiReadinessResult`."""
    if not isinstance(raw, dict):
        return None
    if raw.get("status") == "unavailable":
        return AiReadinessResult(
            status="unavailable",
            error=str(raw.get("error")) if raw.get("error") is not None else None,
        )
    if "robots_bots" not in raw and "structured_data" not in raw:
        return None

    raw_bots = raw.get("robots_bots")
    bots_dict: dict[AiBotName, AiBotAccessStatus] = {}
    for bot in _AI_BOT_NAMES:
        val = raw_bots.get(bot) if isinstance(raw_bots, dict) else None
        bots_dict[bot] = (
            cast(AiBotAccessStatus, val)
            if isinstance(val, str) and val in _VALID_BOT_STATUSES
            else "unknown"
        )

    raw_sd = raw.get("structured_data")
    sd_dict: dict[str, bool] = {
        schema_type: bool(raw_sd.get(schema_type)) if isinstance(raw_sd, dict) else False
        for schema_type in _STRUCTURED_DATA_TYPES
    }

    robots_code = raw.get("robots_txt_status")
    llms_code = raw.get("llms_txt_status")
    ttfb = raw.get("mobile_ttfb_ms")
    hint = raw.get("llms_txt_remediation_hint")

    return AiReadinessResult(
        status="ok",
        robots_txt_status=robots_code if isinstance(robots_code, int) else None,
        robots_bots=bots_dict,
        llms_txt_status=llms_code if isinstance(llms_code, int) else None,
        llms_txt_remediation_hint=hint if isinstance(hint, str) else None,
        structured_data=sd_dict,
        dawn_os2_structured_data=bool(raw.get("dawn_os2_structured_data", False)),
        mobile_ttfb_ms=ttfb if isinstance(ttfb, int) else None,
    )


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
                session_factory=session_factory,
            )
        except Exception as exc:  # noqa: BLE001 — background task boundary must not crash worker loop
            logger.error("public_audit_background_failed", run_id=str(run_id), error=str(exc))


async def build_audit_report_response(
    run: AuditRun,
    *,
    storage: S3StorageClient,
    settings: Settings,
) -> PublicAuditReportResponse:
    """Serialize an `AuditRun` into `PublicAuditReportResponse` using short-lived signed URLs."""
    ttl = settings.signed_artifact_ttl_seconds

    async def _signed_url(key: str | None) -> str | None:
        if not key:
            return None
        return await storage.generate_presigned_url(key, expires_in=ttl)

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

    terminal = run.status not in {"pending", "running"}
    default_step: AuditProgressStep = (
        "failed"
        if run.status == ScanStatus.ERROR.value
        else ("complete" if terminal else "queued")
    )
    effective_step = _normalize_progress_step(run.progress_step, default=default_step)
    if terminal and effective_step == "queued":
        effective_step = default_step
    effective_percent = (
        100 if (terminal and run.progress_percent == 0) else run.progress_percent
    )

    raw_partial: dict[str, Any] = run.partial_results if isinstance(run.partial_results, dict) else {}
    raw_readiness = run.ai_readiness_json if run.ai_readiness_json is not None else raw_partial.get("ai_readiness")
    ai_readiness = _coerce_ai_readiness(raw_readiness)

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
        video_mobile_url=await _signed_url(run.video_mobile_key),
        video_desktop_url=await _signed_url(run.video_desktop_key),
        screenshot_mobile_url=await _signed_url(run.screenshot_mobile_key),
        screenshot_desktop_url=await _signed_url(run.screenshot_desktop_key),
        diff_mobile_url=await _signed_url(run.diff_mobile_key),
        diff_desktop_url=await _signed_url(run.diff_desktop_key),
        deprecated_script_tags=deprecated_2027,
        deprecated_script_tag_apps=deprecated_app_responses,
        broken_scripts=broken,
        scripts=scripts,
        incidents=incidents,
        ai_diagnosis=run.ai_diagnosis,
        ai_readiness=ai_readiness,
        report_payload=payload_dict,
        partial_results=PublicAuditPartialResults(ai_readiness=ai_readiness),
        progress_step=effective_step,
        progress_percent=effective_percent,
        error_message=run.error_message,
        expires_at=run.expires_at,
        started_at=run.started_at,
        finished_at=run.finished_at,
        created_at=run.created_at,
    )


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
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PublicAuditCreateResponse:
    """Validate URL, Turnstile, deduplication (15m), and rate limits, then enqueue async audit."""
    # 1. Strict pre-connection anti-SSRF validation BEFORE rate-limit or Chromium dispatch
    validated = await ssrf_guard.validate_url(payload.store_url)
    client_ip = extract_client_ip(request)

    # 2. Cloudflare Turnstile verification (active iff TURNSTILE_SECRET_KEY is configured)
    await audit_guard.verify_turnstile(
        turnstile_token=payload.turnstile_token,
        client_ip=client_ip,
    )

    # 3. 15-minute domain deduplication cache (prevents duplicate Chromium runs)
    now = datetime.now(UTC)
    frontend_base = settings.frontend_url.rstrip("/")
    recent_run = await audit_guard.find_recent_deduplicated_run(
        session,
        store_domain=validated.hostname,
        now=now,
    )
    if recent_run is not None:
        return PublicAuditCreateResponse(
            run_id=recent_run.id,
            public_token=recent_run.public_token,
            status=recent_run.status,
            store_url=recent_run.store_url,
            store_domain=recent_run.store_domain,
            report_url=f"{frontend_base}/audit/{recent_run.public_token}",
            deduplicated=True,
            expires_at=recent_run.expires_at,
            created_at=recent_run.created_at,
        )

    # 4. Enforce Redis / memory rate limits per IP and per store domain
    await audit_guard.enforce_rate_limits(
        client_ip=client_ip,
        store_domain=validated.hostname,
    )

    # 5. Persist pending run with 192-bit token & 7-day TTL; strictly ignore `wait=True`
    if payload.wait:
        logger.info("public_audit_wait_ignored", store_domain=validated.hostname)

    public_token = generate_public_token()
    expires_at = now + timedelta(days=settings.public_audit_token_ttl_days)
    run = AuditRun(
        store_id=None,
        tenant_id=None,
        public_token=public_token,
        trigger=RunTrigger.PUBLIC_AUDIT.value,
        store_url=validated.normalized_url,
        store_domain=validated.hostname,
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
    await audit_guard.record_deduplicated_run(
        store_domain=validated.hostname,
        run_id=run.id,
    )

    dispatched_to_worker = False
    if settings.taskiq_enabled:
        try:
            await execute_audit_run_task.kiq(str(run.id))
            dispatched_to_worker = True
        except Exception as exc:  # noqa: BLE001 — fallback to local BackgroundTasks if Redis unavailable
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


@router.get("/audit/{token}", response_model=PublicAuditReportResponse)
async def get_public_audit(
    token: str,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    storage: Annotated[S3StorageClient, Depends(get_storage_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    caller_tenant: Annotated[Tenant | None, Depends(get_optional_tenant)] = None,
) -> PublicAuditReportResponse:
    """Retrieve a shareable public audit report (`/audit/[token]`), enforcing 7-day TTL."""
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

    # Anti-IDOR: an authenticated tenant cannot probe another tenant's store run
    if caller_tenant is not None and run.tenant_id is not None and caller_tenant.id != run.tenant_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Public audit report not found.",
        )

    is_owner = (
        caller_tenant is not None
        and run.tenant_id is not None
        and caller_tenant.id == run.tenant_id
    )
    if not is_owner and is_public_audit_expired(run, settings):
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Ce rapport d'audit public a expiré (rétention maximale de 7 jours).",
        )

    return await build_audit_report_response(run, storage=storage, settings=settings)

"""End-to-end audit orchestration pipeline connecting Stage 1 scanner to Stage 2 persistence.

Executes:
1. Playwright StoreAuditor (with strict anti-SSRF & optional consensus re-test)
2. Isolation of /password and Cloudflare bot_challenge states (zero false incidents, zero AI)
3. Cross-run SHA-256 script mutation diffing (SecurityDiffEngine)
4. Zero-AI-cost local SSIM visual regression comparison (VisualComparator)
5. S3/R2 upload of retained WebM videos, screenshots, and SSIM diff heatmaps + local cleanup
6. Strictly event-driven LiteLLM/Pydantic AI diagnostics (with deterministic fallback)
7. Atomic PostgreSQL persistence of AuditRun, ScriptSnapshot, Incident, and Store state
"""

from __future__ import annotations

import asyncio
import shutil
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import structlog
from sqlalchemy import desc, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.csp_models import CspObservedPage
from app.db.models import (
    AuditRun,
    Incident,
    IncidentStatus,
    RunTrigger,
    ScriptSnapshot,
    Store,
    Tenant,
)
from app.scanner.ai_readiness import scan_ai_readiness
from app.scanner.analyzer import (
    deduplicate_deprecated_script_tags,
    resolve_hijack_target_host,
    sanitize_captured_script,
)
from app.scanner.audit_store import StoreAuditor
from app.scanner.checkout_runner import SQLAlchemyFlowRepository
from app.scanner.models import (
    DeprecatedScriptTagApp,
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
)
from app.scanner.ssrf_guard import SSRFBlockedError
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.csp_normalizer import sanitize_url
from app.services.notifications import NotificationService
from app.services.security_diff import (
    BaselineScriptRecord,
    SecurityDiffEngine,
    SecurityDiffResult,
    canonicalize_script_url,
)
from app.services.storage import (
    S3StorageClient,
    StorageError,
    build_private_diff_key,
    build_private_screenshot_key,
    build_private_video_key,
    build_public_diff_key,
    build_public_screenshot_key,
    build_public_video_key,
    build_store_baseline_key,
)
from app.services.visual_diff import VisualComparator, VisualDiffResult

logger = structlog.get_logger(__name__)


def _pick_representative_screenshot(vp_result: ViewportScanResult) -> Path | None:
    """Pick the most informative existing screenshot for a viewport (preferring later funnel steps)."""
    for step in reversed(vp_result.steps):
        if step.screenshot_path:
            candidate = Path(step.screenshot_path)
            if candidate.is_file():
                return candidate
    return None


def _collect_artifact_dirs(audit_result: StoreAuditResult) -> set[Path]:
    """Identify temporary run directories produced by StoreAuditor for cleanup after S3 upload."""
    dirs: set[Path] = set()
    for vp in audit_result.viewport_results:
        if vp.video_path:
            p = Path(vp.video_path)
            if p.parent.exists():
                dirs.add(p.parent)
        for step in vp.steps:
            if step.screenshot_path:
                p = Path(step.screenshot_path)
                if p.parent.exists():
                    dirs.add(p.parent)
    return dirs


def _cleanup_dirs(dirs: set[Path]) -> None:
    for directory in dirs:
        try:
            if directory.is_dir():
                shutil.rmtree(directory, ignore_errors=True)
        except OSError:
            pass


class AuditPipeline:
    """Coordinates scanner execution, diffing, storage upload, AI diagnosis, and DB persistence."""

    def __init__(
        self,
        *,
        auditor: StoreAuditor,
        storage: S3StorageClient,
        visual_comparator: VisualComparator | None = None,
        security_diff_engine: SecurityDiffEngine | None = None,
        ai_diagnostics: AIDiagnosticsService | None = None,
        notification_service: NotificationService | None = None,
        ai_readiness_scanner: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
    ) -> None:
        self._auditor = auditor
        self._storage = storage
        self._visual_comparator = visual_comparator or VisualComparator()
        self._security_diff = security_diff_engine or SecurityDiffEngine()
        self._ai_diagnostics = ai_diagnostics or AIDiagnosticsService()
        self._notifications = notification_service or NotificationService()
        self._ai_readiness_scanner = ai_readiness_scanner or scan_ai_readiness

    async def _load_previous_baseline_scripts(
        self,
        session: AsyncSession,
        store_id: uuid.UUID,
        current_run_id: uuid.UUID,
    ) -> list[BaselineScriptRecord]:
        """Fetch script snapshots from the store's most recent completed run."""
        prev_run_stmt = (
            select(AuditRun.id)
            .where(
                AuditRun.store_id == store_id,
                AuditRun.id != current_run_id,
                AuditRun.status.in_(
                    [ScanStatus.HEALTHY.value, ScanStatus.INCIDENT_DETECTED.value]
                ),
            )
            .order_by(desc(AuditRun.created_at))
            .limit(1)
        )
        prev_run_id = (await session.execute(prev_run_stmt)).scalar_one_or_none()
        if prev_run_id is None:
            return []

        snap_stmt = select(ScriptSnapshot).where(ScriptSnapshot.run_id == prev_run_id)
        rows = (await session.execute(snap_stmt)).scalars().all()
        return [
            BaselineScriptRecord(
                canonical_url=row.canonical_url,
                url=row.url,
                hostname=row.hostname,
                sha256=row.sha256,
                size_bytes=row.size_bytes,
                status_code=row.status_code,
                is_third_party=row.is_third_party,
                is_script_tag_2027=row.is_script_tag_2027,
                is_broken=row.is_broken,
                app_name=row.app_name,
            )
            for row in rows
        ]

    async def _safe_upload_file(self, key: str, path: Path) -> str | None:
        try:
            stored = await self._storage.upload_file(key, path)
            return stored.key
        except (StorageError, OSError) as exc:
            logger.warning("artifact_upload_failed", key=key, path=str(path), error=str(exc))
            return None

    async def _safe_upload_bytes(
        self, key: str, data: bytes, *, content_type: str = "image/png"
    ) -> str | None:
        try:
            stored = await self._storage.upload_bytes(key, data, content_type=content_type)
            return stored.key
        except StorageError as exc:
            logger.warning("artifact_bytes_upload_failed", key=key, error=str(exc))
            return None

    async def _safe_download_bytes(self, key: str) -> bytes | None:
        try:
            return await self._storage.download_bytes(key)
        except StorageError as exc:
            logger.warning("artifact_download_failed", key=key, error=str(exc))
            return None

    async def execute_run(
        self,
        session: AsyncSession,
        run: AuditRun,
        *,
        store: Store | None = None,
        require_consensus: bool | None = None,
        keep_video_always: bool | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> AuditRun:
        """Execute a pending `AuditRun` end-to-end and persist all derived records."""
        is_public = run.trigger == RunTrigger.PUBLIC_AUDIT.value
        effective_consensus = (
            require_consensus if require_consensus is not None else True
        )
        effective_keep_video = (
            keep_video_always if keep_video_always is not None else is_public
        )

        run.status = "running"
        run.progress_step = "product_discovery"
        run.progress_percent = 10
        run.started_at = datetime.now(UTC)
        if session_factory is not None:
            await session.commit()
        else:
            await session.flush()

        progress_lock = asyncio.Lock()

        async def _report_progress(
            step: str | None,
            percent: int | None,
            *,
            partial_update: dict[str, Any] | None = None,
            ai_readiness_update: dict[str, Any] | None = None,
        ) -> None:
            if session_factory is None:
                if step is not None:
                    run.progress_step = step
                if percent is not None:
                    run.progress_percent = percent
                if partial_update is not None:
                    merged = dict(run.partial_results or {})
                    merged.update(partial_update)
                    run.partial_results = merged
                if ai_readiness_update is not None:
                    run.ai_readiness_json = ai_readiness_update
                return
            async with progress_lock:
                await self._persist_progress(
                    session_factory,
                    run.id,
                    step=step,
                    percent=percent,
                    partial_results=partial_update,
                    ai_readiness_json=ai_readiness_update,
                )

        async def _progress_hook(step: str, percent: int) -> None:
            await _report_progress(step, percent)

        readiness_payload: dict[str, Any] | None = None

        async def _collect_ai_readiness() -> dict[str, Any]:
            try:
                scanned = await self._ai_readiness_scanner(run.store_url)
            except (httpx.RequestError, TimeoutError, SSRFBlockedError) as exc:
                logger.warning(
                    "ai_readiness_scan_failed",
                    run_id=str(run.id),
                    error=type(exc).__name__,
                )
                scanned = {
                    "status": "unavailable",
                    "error": type(exc).__name__,
                }
            await _report_progress(
                None,
                None,
                partial_update={"ai_readiness": scanned},
                ai_readiness_update=scanned,
            )
            return scanned

        flow_repo = SQLAlchemyFlowRepository(session, session_factory=session_factory)
        artifact_dirs: set[Path] = set()
        readiness_task: asyncio.Task[dict[str, Any]] | None = None
        if is_public:
            readiness_task = asyncio.create_task(_collect_ai_readiness())

        try:
            audit_result = await self._auditor.audit_store(
                run.store_url,
                require_consensus=effective_consensus,
                keep_video_always=effective_keep_video,
                flow_repository=flow_repo,
                store_id=store.id if store is not None else None,
                progress_hook=_progress_hook,
            )
            artifact_dirs = _collect_artifact_dirs(audit_result)
            if audit_result.status in {
                ScanStatus.PASSWORD_PROTECTED,
                ScanStatus.BOT_CHALLENGE,
            }:
                if readiness_task is not None and not readiness_task.done():
                    readiness_task.cancel()
                    try:
                        await readiness_task
                    except asyncio.CancelledError:
                        pass
                run.ai_readiness_json = None
                run.partial_results = {}
            else:
                if readiness_task is not None:
                    readiness_payload = await readiness_task
                else:
                    readiness_payload = await _collect_ai_readiness()
                run.ai_readiness_json = readiness_payload
                merged_partial = dict(run.partial_results or {})
                merged_partial["ai_readiness"] = readiness_payload
                run.partial_results = merged_partial
        except Exception as exc:
            if readiness_task is not None and not readiness_task.done():
                readiness_task.cancel()
                try:
                    await readiness_task
                except asyncio.CancelledError:
                    pass
            run.status = ScanStatus.ERROR.value
            run.progress_step = "failed"
            run.progress_percent = 100
            run.error_message = str(exc) or type(exc).__name__
            run.finished_at = datetime.now(UTC)
            if store is not None:
                store.last_status = ScanStatus.ERROR.value
                store.last_checked_at = run.finished_at
            await session.commit()
            raise

        try:
            await self._process_and_persist_result(
                session=session,
                run=run,
                store=store,
                audit_result=audit_result,
                keep_video_always=effective_keep_video,
            )
            await session.commit()
            return run
        finally:
            _cleanup_dirs(artifact_dirs)

    @staticmethod
    async def _persist_progress(
        session_factory: async_sessionmaker[AsyncSession],
        run_id: uuid.UUID,
        *,
        step: str | None,
        percent: int | None,
        partial_results: dict[str, Any] | None = None,
        ai_readiness_json: dict[str, Any] | None = None,
    ) -> None:
        try:
            async with session_factory() as progress_session:
                run_row = (
                    await progress_session.execute(
                        select(AuditRun).where(AuditRun.id == run_id)
                    )
                ).scalar_one_or_none()
                if run_row is None:
                    return
                if step is not None:
                    run_row.progress_step = step
                if percent is not None:
                    run_row.progress_percent = percent
                if partial_results is not None:
                    merged = dict(run_row.partial_results or {})
                    merged.update(partial_results)
                    run_row.partial_results = merged
                if ai_readiness_json is not None:
                    run_row.ai_readiness_json = ai_readiness_json
                await progress_session.commit()
        except OperationalError as exc:
            logger.warning(
                "audit_progress_persist_skipped",
                run_id=str(run_id),
                step=step,
                percent=percent,
                error=str(exc),
            )

    async def _process_and_persist_result(
        self,
        *,
        session: AsyncSession,
        run: AuditRun,
        store: Store | None,
        audit_result: StoreAuditResult,
        keep_video_always: bool,
    ) -> None:
        finished_at = audit_result.finished_at or datetime.now(UTC)
        run.store_url = audit_result.store_url
        run.store_domain = audit_result.store_domain
        run.product_used_url = audit_result.product_used_url
        run.duration_ms = audit_result.duration_ms
        run.consensus_retested = audit_result.consensus_retested
        run.consensus_confirmed = audit_result.consensus_confirmed
        run.finished_at = finished_at

        # 1. Cleanly isolate non-outage states (/password & Cloudflare bot_challenge)
        if audit_result.status in {ScanStatus.PASSWORD_PROTECTED, ScanStatus.BOT_CHALLENGE}:
            run.status = audit_result.status.value
            run.progress_step = "complete"
            run.progress_percent = 100
            run.incidents_count = 0
            run.ai_diagnosis = None
            run.report_payload = {
                "isolated_state": audit_result.status.value,
                "viewports": [],
                "js_errors": [],
                "security_diff": None,
                "visual_diffs": {},
            }
            if store is not None:
                store.last_status = audit_result.status.value
                store.last_checked_at = finished_at
            return

        # 2. Sanitize scripts & compute deduplicated single-source-of-truth lists
        sanitized_scripts = [
            sanitize_captured_script(s, store_domain=audit_result.store_domain)
            for s in audit_result.scripts
        ]
        validated_broken = [
            s for s in sanitized_scripts if s.is_broken and s.is_third_party and bool(s.url)
        ]
        validated_deprecated = [
            s for s in sanitized_scripts if s.is_script_tag_2027 and s.is_third_party
        ]
        mutated_canonicals: set[str] = set()

        # Cross-run SHA-256 Security Diff (only for monitored stores with prior runs)
        security_diff = SecurityDiffResult(has_baseline=False)
        if store is not None:
            previous_baseline = await self._load_previous_baseline_scripts(
                session, store.id, run.id
            )
            security_diff = self._security_diff.compare(sanitized_scripts, previous_baseline)
            mutated_canonicals = {m.canonical_url for m in security_diff.mutations}

        hash_changed_urls = {
            s.url
            for s in sanitized_scripts
            if canonicalize_script_url(s.url) in mutated_canonicals
        }
        deprecated_apps = deduplicate_deprecated_script_tags(
            validated_deprecated,
            store_domain=audit_result.store_domain,
            hash_changed_urls=hash_changed_urls,
        )

        # Propagate sanitized lists into audit_result before invoking diagnostics
        audit_result = audit_result.model_copy(
            update={
                "scripts": sanitized_scripts,
                "broken_scripts": validated_broken,
                "deprecated_script_tags": validated_deprecated,
                "deprecated_script_tag_apps": deprecated_apps,
                "deprecated_script_tags_files_count": len(validated_deprecated),
            }
        )

        # 3. Visual SSIM comparison & artifact upload (videos, screenshots, diff overlays)
        visual_diffs: dict[str, VisualDiffResult] = {}
        extra_incidents: list[DetectedIncident] = list(security_diff.incidents)

        for vp_result in audit_result.viewport_results:
            vp_name = vp_result.viewport.value
            screenshot_path = _pick_representative_screenshot(vp_result)

            if screenshot_path is not None:
                if store is not None:
                    shot_key = build_private_screenshot_key(
                        store.tenant_id, store.id, run.id, vp_name, "final"
                    )
                else:
                    shot_key = build_public_screenshot_key(run.public_token, vp_name, "final")
                uploaded_shot_key = await self._safe_upload_file(shot_key, screenshot_path)
                if vp_result.viewport == ViewportProfile.MOBILE:
                    run.screenshot_mobile_key = uploaded_shot_key
                else:
                    run.screenshot_desktop_key = uploaded_shot_key

                # SSIM comparison against store baseline (for monitored stores)
                if store is not None:
                    baseline_key = (
                        store.baseline_mobile_screenshot_key
                        if vp_result.viewport == ViewportProfile.MOBILE
                        else store.baseline_desktop_screenshot_key
                    )
                    if baseline_key:
                        baseline_bytes = await self._safe_download_bytes(baseline_key)
                        if baseline_bytes:
                            vdiff = self._visual_comparator.compare(baseline_bytes, screenshot_path)
                            visual_diffs[vp_name] = vdiff
                            if vp_result.viewport == ViewportProfile.MOBILE:
                                run.mobile_ssim_score = vdiff.ssim_score
                            else:
                                run.desktop_ssim_score = vdiff.ssim_score

                            if vdiff.is_anomaly:
                                run.visual_anomaly_detected = True
                                diff_key_uploaded: str | None = None
                                if vdiff.diff_image_bytes:
                                    diff_target_key = (
                                        build_private_diff_key(
                                            store.tenant_id, store.id, run.id, vp_name
                                        )
                                        if store is not None
                                        else build_public_diff_key(run.public_token, vp_name)
                                    )
                                    diff_key_uploaded = await self._safe_upload_bytes(
                                        diff_target_key,
                                        vdiff.diff_image_bytes,
                                        content_type="image/png",
                                    )
                                    if vp_result.viewport == ViewportProfile.MOBILE:
                                        run.diff_mobile_key = diff_key_uploaded
                                    else:
                                        run.diff_desktop_key = diff_key_uploaded

                                extra_incidents.append(
                                    DetectedIncident(
                                        incident_type=IncidentType.VISUAL_REGRESSION,
                                        severity=(
                                            IncidentSeverity.HIGH
                                            if vdiff.ssim_score < 0.75
                                            else IncidentSeverity.MEDIUM
                                        ),
                                        title=(
                                            f"Visual layout regression on {vp_name} "
                                            f"(SSIM {vdiff.ssim_score:.3f} < {vdiff.threshold:.2f})"
                                        ),
                                        description=(
                                            f"Local SSIM comparison dropped to {vdiff.ssim_score:.3f} "
                                            f"({vdiff.changed_area_ratio * 100:.1f}% changed pixels) "
                                            f"relative to the store's verified {vp_name} baseline."
                                        ),
                                        viewport=vp_result.viewport,
                                        evidence={
                                            "ssim_score": vdiff.ssim_score,
                                            "threshold": vdiff.threshold,
                                            "changed_area_ratio": vdiff.changed_area_ratio,
                                            "changed_regions": [
                                                r.model_dump() for r in vdiff.changed_regions
                                            ],
                                            "diff_image_key": diff_key_uploaded,
                                        },
                                    )
                                )
                    elif audit_result.status == ScanStatus.HEALTHY:
                        # Establish initial visual baseline on first healthy monitored run
                        new_base_key = build_store_baseline_key(store.id, vp_name)
                        uploaded_base = await self._safe_upload_file(new_base_key, screenshot_path)
                        if uploaded_base:
                            if vp_result.viewport == ViewportProfile.MOBILE:
                                store.baseline_mobile_screenshot_key = uploaded_base
                            else:
                                store.baseline_desktop_screenshot_key = uploaded_base

        # Combine scanner incidents + security diff + visual SSIM incidents, filtering out
        # any 0-count broken-script or native-only script-tag incidents.
        raw_combined_incidents: list[DetectedIncident] = (
            list(audit_result.incidents) + extra_incidents
        )
        all_incidents = [
            inc
            for inc in raw_combined_incidents
            if not (
                inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT
                and not validated_broken
            )
            and not (
                inc.incident_type == IncidentType.SCRIPT_TAG_2027_DEPRECATED
                and not deprecated_apps
            )
        ]
        audit_result = audit_result.model_copy(update={"incidents": [
            inc
            for inc in audit_result.incidents
            if not (
                inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT
                and not validated_broken
            )
            and not (
                inc.incident_type == IncidentType.SCRIPT_TAG_2027_DEPRECATED
                and not deprecated_apps
            )
        ]})
        final_status = (
            ScanStatus.INCIDENT_DETECTED
            if all_incidents
            else (
                ScanStatus.HEALTHY
                if audit_result.status == ScanStatus.INCIDENT_DETECTED
                else audit_result.status
            )
        )

        # Upload WebM videos ONLY if keep_video_always (public audit) or confirmed incident
        retain_video = keep_video_always or (final_status == ScanStatus.INCIDENT_DETECTED)
        if retain_video:
            for vp_result in audit_result.viewport_results:
                if vp_result.video_path and not vp_result.video_deleted:
                    video_file = Path(vp_result.video_path)
                    if video_file.is_file():
                        vkey = (
                            build_private_video_key(
                                store.tenant_id, store.id, run.id, vp_result.viewport.value
                            )
                            if store is not None
                            else build_public_video_key(run.public_token, vp_result.viewport.value)
                        )
                        uploaded_vkey = await self._safe_upload_file(vkey, video_file)
                        if vp_result.viewport == ViewportProfile.MOBILE:
                            run.video_mobile_key = uploaded_vkey
                        else:
                            run.video_desktop_key = uploaded_vkey

        # 4. Event-driven AI Diagnostics (0 calls when healthy / no mutations / no visual anomaly)
        ai_report = await self._ai_diagnostics.diagnose(
            audit_result,
            security_diff=security_diff,
            visual_diffs=visual_diffs,
            extra_incidents=extra_incidents,
        )

        # 5. Populate Run telemetry & JSONB report payload (single source of truth counters)
        run.status = final_status.value
        run.progress_step = "complete"
        run.progress_percent = 100
        run.checkout_hijack_detected = audit_result.checkout_hijack_detected
        run.duplicate_jquery_detected = audit_result.duplicate_jquery_detected
        run.deprecated_script_tags_count = len(deprecated_apps)
        run.broken_scripts_count = len(validated_broken)
        run.js_errors_count = len(audit_result.js_errors)
        run.incidents_count = len(all_incidents)
        run.ai_diagnosis = ai_report.model_dump(mode="json") if ai_report else None
        run.report_payload = self._build_report_payload(
            audit_result=audit_result,
            deprecated_apps=deprecated_apps,
            all_incidents=all_incidents,
            security_diff=security_diff,
            visual_diffs=visual_diffs,
        )

        # 6. Persist ScriptSnapshot rows with SHA-256 history (EMPTY_SHA256 already normalized to None)
        for script in sanitized_scripts:
            canonical = canonicalize_script_url(script.url)
            prev_hash = security_diff.previous_hashes_by_canonical.get(canonical)
            session.add(
                ScriptSnapshot(
                    run_id=run.id,
                    store_id=store.id if store else None,
                    url=script.url,
                    canonical_url=canonical[:1024],
                    hostname=script.hostname[:255],
                    viewport=script.viewport.value,
                    status_code=script.status_code,
                    sha256=script.sha256,
                    previous_sha256=prev_hash,
                    hash_changed=canonical in mutated_canonicals,
                    size_bytes=script.size_bytes,
                    content_type=script.content_type[:255] if script.content_type else None,
                    is_third_party=script.is_third_party,
                    is_script_tag_2027=script.is_script_tag_2027,
                    shop_param=script.shop_param[:255] if script.shop_param else None,
                    is_broken=script.is_broken,
                    app_name=script.app_name[:160] if script.app_name else None,
                    app_category=script.app_category[:120] if script.app_category else None,
                    migration_hint=script.migration_hint,
                )
            )

        # 7. Persist Incident rows
        created_incidents: list[Incident] = []
        for inc in all_incidents:
            incident_row = Incident(
                run_id=run.id,
                store_id=store.id if store else None,
                tenant_id=store.tenant_id if store else run.tenant_id,
                incident_type=inc.incident_type.value,
                severity=inc.severity.value,
                status=IncidentStatus.OPEN.value,
                viewport=inc.viewport.value if inc.viewport else None,
                title=inc.title[:300],
                description=inc.description,
                evidence=inc.evidence,
                ai_summary=ai_report.executive_summary if ai_report else None,
                ai_root_cause=ai_report.root_cause if ai_report else None,
                ai_remediation_steps=ai_report.remediation_steps if ai_report else [],
                ai_confidence=ai_report.confidence if ai_report else None,
                ai_provider=ai_report.provider if ai_report else None,
            )
            session.add(incident_row)
            created_incidents.append(incident_row)

        # 8. Update monitored store metadata, live CSP headers, observed scan pages & alerts
        if store is not None:
            store.last_status = final_status.value
            store.last_checked_at = finished_at
            if final_status == ScanStatus.HEALTHY:
                store.last_healthy_at = finished_at
            if audit_result.observed_csp_headers is not None:
                obs_csp = audit_result.observed_csp_headers
                store.observed_csp_header = obs_csp.enforce_header
                store.observed_csp_report_only_header = obs_csp.report_only_header
                store.observed_reporting_endpoints = obs_csp.reporting_endpoints
                store.observed_csp_captured_at = obs_csp.captured_at

            # Record distinct synthetic scan pages in csp_observed_pages for honest coverage tracking
            scanned_urls = {
                step.url
                for vp in audit_result.viewport_results
                for step in vp.steps
                if step.success and step.url
            }
            for raw_page_url in scanned_urls:
                norm_url, _, norm_path = sanitize_url(raw_page_url, collapse_ids=True)
                if not norm_url or not norm_path:
                    continue
                existing_page = (
                    await session.execute(
                        select(CspObservedPage).where(
                            CspObservedPage.store_id == store.id,
                            CspObservedPage.normalized_url == norm_url,
                        )
                    )
                ).scalar_one_or_none()
                if existing_page is None:
                    session.add(
                        CspObservedPage(
                            store_id=store.id,
                            tenant_id=store.tenant_id,
                            normalized_url=norm_url,
                            path=norm_path,
                            source="synthetic_scan",
                            violation_count=0,
                            first_seen_at=finished_at,
                            last_seen_at=finished_at,
                        )
                    )
                else:
                    existing_page.last_seen_at = finished_at

        if created_incidents and (store is not None or run.tenant_id is not None):
            tenant_id = store.tenant_id if store is not None else run.tenant_id
            tenant_row: Tenant | None = None
            if tenant_id is not None:
                tenant_row = (
                    await session.execute(select(Tenant).where(Tenant.id == tenant_id))
                ).scalar_one_or_none()
            await session.flush()
            await self._notifications.notify_run_incidents(
                run=run,
                incidents=created_incidents,
                store=store,
                tenant=tenant_row,
            )

    @staticmethod
    def _build_report_payload(
        *,
        audit_result: StoreAuditResult,
        deprecated_apps: list[DeprecatedScriptTagApp],
        all_incidents: list[DetectedIncident],
        security_diff: SecurityDiffResult,
        visual_diffs: dict[str, VisualDiffResult],
    ) -> dict[str, Any]:
        hijack_host = audit_result.hijack_target_host or resolve_hijack_target_host(
            (), all_incidents
        )
        return {
            "hijack_target_host": hijack_host,
            "deprecated_script_tag_apps": [
                app.model_dump(mode="json") for app in deprecated_apps
            ],
            "deprecated_script_tags_files_count": len(audit_result.deprecated_script_tags),
            "viewports": [
                {
                    "viewport": vp.viewport.value,
                    "width": vp.width,
                    "height": vp.height,
                    "status": vp.status.value,
                    "final_checkout_url": vp.final_checkout_url,
                    "checkout_hijack_detected": vp.checkout_hijack_detected,
                    "hijack_target_host": vp.hijack_target_host,
                    "checkout_redirect_chain": [
                        hop.model_dump(mode="json") for hop in vp.checkout_redirect_chain
                    ],
                    "jquery_versions": vp.jquery_versions,
                    "duplicate_jquery_detected": vp.duplicate_jquery_detected,
                    "duration_ms": vp.duration_ms,
                    "steps": [
                        {
                            "step": s.step.value,
                            "success": s.success,
                            "url": s.url,
                            "duration_ms": s.duration_ms,
                            "error": s.error,
                        }
                        for s in vp.steps
                    ],
                }
                for vp in audit_result.viewport_results
            ],
            "js_errors": [err.model_dump(mode="json") for err in audit_result.js_errors],
            "security_diff": {
                "has_baseline": security_diff.has_baseline,
                "mutations": [m.model_dump(mode="json") for m in security_diff.mutations],
                "added_third_party_scripts": [
                    a.model_dump(mode="json") for a in security_diff.added_third_party_scripts
                ],
                "removed_third_party_scripts": [
                    r.model_dump(mode="json") for r in security_diff.removed_third_party_scripts
                ],
                "newly_broken_urls": security_diff.newly_broken_urls,
            },
            "visual_diffs": {
                vp_name: vdiff.model_dump(mode="json")
                for vp_name, vdiff in visual_diffs.items()
            },
            "observed_csp_headers": (
                audit_result.observed_csp_headers.model_dump(mode="json")
                if audit_result.observed_csp_headers is not None
                else None
            ),
        }

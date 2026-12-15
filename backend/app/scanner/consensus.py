"""Virgin-context anti-false-positive consensus engine and audit state classification.

Strictly separates:
- `password_protected`: merchant `/password` page (isolated, 0 outage incidents)
- `bot_challenge`: Cloudflare / Akamai / DataDome / hCaptcha / 403 / 429 WAF challenge (isolated)
- `incident_detected`: deterministic anomaly confirmed by fresh `BrowserContext` re-test
- `healthy`: clean shopper funnel execution
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

from app.scanner.analyzer import reconcile_store_audit
from app.scanner.models import (
    CheckoutFlowRecipe,
    DetectedIncident,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
)

RetestViewportFn = Callable[
    [ViewportProfile, Path, CheckoutFlowRecipe | None],
    Awaitable[tuple[ViewportScanResult, bool]],
]


def delete_file_safely(path_str: str | None) -> None:
    """Remove a temporary WebM or screenshot file if it exists on disk."""
    if not path_str:
        return
    try:
        Path(path_str).unlink(missing_ok=True)
    except OSError:
        pass


def classify_viewport_status(
    *,
    password_protected: bool,
    bot_challenge_detected: bool,
    incidents: list[DetectedIncident],
) -> ScanStatus:
    """Classify a single viewport outcome with strict non-outage state isolation."""
    if password_protected:
        return ScanStatus.PASSWORD_PROTECTED
    if bot_challenge_detected:
        return ScanStatus.BOT_CHALLENGE
    if incidents:
        return ScanStatus.INCIDENT_DETECTED
    return ScanStatus.HEALTHY


async def run_consensus_retest(
    viewport_results: list[ViewportScanResult],
    *,
    base_artifacts: Path,
    run_id: str,
    keep_video_always: bool,
    cached_recipe: CheckoutFlowRecipe | None,
    winning_recipe: CheckoutFlowRecipe | None,
    store_domain: str,
    store_id: uuid.UUID | None,
    reset_recipe_fn: Callable[[str], Awaitable[None]],
    save_recipe_fn: Callable[[str, CheckoutFlowRecipe, uuid.UUID | None], Awaitable[None]],
    retest_viewport_fn: RetestViewportFn,
) -> tuple[list[ViewportScanResult], bool, bool, CheckoutFlowRecipe | None]:
    """Re-test any `INCIDENT_DETECTED` viewport inside a virgin `BrowserContext`.

    Returns `(confirmed_results, consensus_retested, consensus_confirmed, winning_recipe)`.
    """
    consensus_retested = False
    consensus_confirmed = False
    confirmed_results: list[ViewportScanResult] = []
    current_cached = cached_recipe
    current_winning = winning_recipe

    for vp_result in viewport_results:
        if vp_result.status == ScanStatus.INCIDENT_DETECTED and vp_result.incidents:
            consensus_retested = True
            has_funnel_failure = any(
                inc.incident_type == IncidentType.CHECKOUT_FLOW_FAILURE
                for inc in vp_result.incidents
            )
            if has_funnel_failure and current_cached is not None:
                await reset_recipe_fn(store_domain)
                current_cached = None

            confirm_dir = base_artifacts / f"{run_id}_{vp_result.viewport.value}_confirm"
            retest, _ = await retest_viewport_fn(
                vp_result.viewport,
                confirm_dir,
                None if has_funnel_failure else current_cached,
            )
            if retest.flow_recipe is not None:
                current_winning = retest.flow_recipe
                current_cached = current_winning
                await save_recipe_fn(store_domain, current_winning, store_id)

            initial_types = {inc.incident_type for inc in vp_result.incidents}
            retest_types = {inc.incident_type for inc in retest.incidents}
            overlapping_types = initial_types & retest_types

            if overlapping_types and retest.status == ScanStatus.INCIDENT_DETECTED:
                consensus_confirmed = True
                delete_file_safely(vp_result.video_path)
                retest.incidents = [
                    inc for inc in retest.incidents if inc.incident_type in overlapping_types
                ]
                confirmed_results.append(retest)
            else:
                # Transient anomaly did NOT reproduce (or re-test hit bot_challenge / healthy)
                delete_file_safely(vp_result.video_path)
                if not keep_video_always:
                    delete_file_safely(retest.video_path)
                    retest.video_path = None
                    retest.video_deleted = True
                if retest.status == ScanStatus.INCIDENT_DETECTED:
                    retest.incidents = []
                    retest.status = ScanStatus.HEALTHY
                confirmed_results.append(retest)
        else:
            confirmed_results.append(vp_result)

    return confirmed_results, consensus_retested, consensus_confirmed, current_winning


def aggregate_store_audit_result(
    *,
    store_url: str,
    store_domain: str,
    product_used_url: str | None,
    viewport_results: list[ViewportScanResult],
    started_at: datetime,
    elapsed_ms: int,
    consensus_retested: bool,
    consensus_confirmed: bool,
    flow_recipe: CheckoutFlowRecipe | None = None,
) -> StoreAuditResult:
    """Aggregate multi-viewport results and reconcile single-source-of-truth counters."""
    all_errors = [err for vp in viewport_results for err in vp.js_errors]
    all_incidents = [inc for vp in viewport_results for inc in vp.incidents]
    dup_jquery = any(vp.duplicate_jquery_detected for vp in viewport_results)
    hijack = any(vp.checkout_hijack_detected for vp in viewport_results)

    if any(vp.status == ScanStatus.PASSWORD_PROTECTED for vp in viewport_results):
        overall_status = ScanStatus.PASSWORD_PROTECTED
    elif any(vp.status == ScanStatus.BOT_CHALLENGE for vp in viewport_results) and not all_incidents:
        overall_status = ScanStatus.BOT_CHALLENGE
    elif all_incidents:
        overall_status = ScanStatus.INCIDENT_DETECTED
    else:
        overall_status = ScanStatus.HEALTHY

    raw_result = StoreAuditResult(
        store_url=store_url,
        store_domain=store_domain,
        status=overall_status,
        started_at=started_at,
        finished_at=datetime.now(UTC),
        duration_ms=elapsed_ms,
        product_used_url=product_used_url,
        viewport_results=viewport_results,
        js_errors=all_errors,
        duplicate_jquery_detected=dup_jquery,
        checkout_hijack_detected=hijack,
        incidents=all_incidents,
        consensus_retested=consensus_retested,
        consensus_confirmed=consensus_confirmed,
        flow_recipe=flow_recipe,
    )
    return reconcile_store_audit(raw_result)

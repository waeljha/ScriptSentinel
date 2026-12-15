"""Event-driven AI diagnostic layer (LiteLLM + Pydantic v2) with deterministic fallback.

Cost & Reliability Invariants:
- NEVER invoked on healthy runs, `/password` storefronts, or Cloudflare `bot_challenge` pages.
- Invoked ONLY when confirmed incidents, SHA-256 script mutations, or SSIM visual regressions occur.
- Outputs are strictly validated by Pydantic v2 (`AIDiagnosticReport`).
- Falls back transparently to a domain-specific Shopify deterministic rule engine when no LLM
  API key is configured or if the external provider times out / returns malformed output.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import litellm
import structlog
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.scanner.analyzer import (
    deduplicate_deprecated_script_tags,
    extract_hostname_from_url,
    resolve_hijack_target_host,
    sanitize_captured_script,
)
from app.scanner.models import (
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
)
from app.scanner.ssrf_guard import is_native_shopify_domain
from app.services.security_diff import SecurityDiffResult
from app.services.visual_diff import VisualDiffResult

logger = structlog.get_logger(__name__)

SEVERITY_RANK: dict[IncidentSeverity, int] = {
    IncidentSeverity.CRITICAL: 4,
    IncidentSeverity.HIGH: 3,
    IncidentSeverity.MEDIUM: 2,
    IncidentSeverity.LOW: 1,
}


class AIDiagnosticPayload(BaseModel):
    """Strict JSON schema expected from the LLM (validated via Pydantic v2)."""

    executive_summary: str = Field(min_length=10, max_length=1200)
    business_impact: str = Field(min_length=10, max_length=1000)
    root_cause: str = Field(min_length=10, max_length=1500)
    severity_assessment: IncidentSeverity
    affected_apps: list[str] = Field(default_factory=list)
    remediation_steps: list[str] = Field(min_length=1, max_length=10)
    script_tag_2027_action_plan: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class AIDiagnosticReport(AIDiagnosticPayload):
    """Persisted & API-facing diagnostic report with provider telemetry."""

    provider: str
    used_fallback: bool
    invoked_ai: bool


SYSTEM_PROMPT = """You are ScriptSentinel's Principal Shopify Security & Storefront Reliability Engineer.
Analyze the provided synthetic audit evidence (checkout redirects, SHA-256 script mutations,
Shopify March 1, 2027 deprecated Script Tags `?shop=...myshopify.com`, broken 404/410 scripts,
uncaught JS errors, duplicate jQuery, and SSIM visual regression scores).

Return ONLY a valid JSON object matching this exact schema:
{
  "executive_summary": "2-3 concise sentences summarizing the primary risk and store state.",
  "business_impact": "Direct revenue, conversion, compliance, or security impact for the merchant.",
  "root_cause": "Technical root cause citing exact domains, app names, SHA-256 changes, or errors.",
  "severity_assessment": "critical" | "high" | "medium" | "low",
  "affected_apps": ["list of implicated Shopify app names or domains"],
  "remediation_steps": ["ordered concrete steps a merchant or Shopify developer can execute now"],
  "script_tag_2027_action_plan": ["migration steps for any ?shop= Script Tags before March 1, 2027"],
  "confidence": 0.85
}
Do not include markdown fences or commentary outside the JSON object."""


def should_invoke_diagnostics(
    audit: StoreAuditResult,
    *,
    security_diff: SecurityDiffResult | None = None,
    visual_diffs: dict[str, VisualDiffResult] | None = None,
    extra_incidents: list[DetectedIncident] | None = None,
) -> bool:
    """Gate enforcing strictly event-driven diagnostics (zero calls on healthy/isolated runs)."""
    if audit.status in {ScanStatus.PASSWORD_PROTECTED, ScanStatus.BOT_CHALLENGE}:
        return False

    has_incidents = bool(audit.incidents) or bool(extra_incidents)
    has_mutations = bool(security_diff and security_diff.mutations)
    has_visual_anomaly = bool(visual_diffs and any(v.is_anomaly for v in visual_diffs.values()))
    return has_incidents or has_mutations or has_visual_anomaly


def should_invoke_live_llm(
    audit: StoreAuditResult,
    combined_incidents: list[DetectedIncident],
    *,
    security_diff: SecurityDiffResult | None = None,
    visual_diffs: dict[str, VisualDiffResult] | None = None,
) -> bool:
    """Gate restricting external paid LLM calls to confirmed, critical, or SHA-256/SSIM anomalies.

    Unconfirmed passive warnings (e.g. legacy `?shop=` Script Tag inventory or duplicate jQuery
    on a healthy public scan) use the instant zero-cost deterministic Shopify engine instead.
    """
    if audit.status in {
        ScanStatus.HEALTHY,
        ScanStatus.PASSWORD_PROTECTED,
        ScanStatus.BOT_CHALLENGE,
    } and not (
        (security_diff and security_diff.mutations)
        or (visual_diffs and any(v.is_anomaly for v in visual_diffs.values()))
    ):
        return False

    if audit.consensus_confirmed:
        return True
    if security_diff and security_diff.mutations:
        return True
    if visual_diffs and any(v.is_anomaly for v in visual_diffs.values()):
        return True

    critical_types = {
        IncidentType.CHECKOUT_HIJACKING,
        IncidentType.CHECKOUT_FLOW_FAILURE,
        IncidentType.SCRIPT_HASH_MUTATION,
        IncidentType.VISUAL_REGRESSION,
    }
    return any(
        inc.severity == IncidentSeverity.CRITICAL or inc.incident_type in critical_types
        for inc in combined_incidents
    )


def _extract_json_block(raw_text: str) -> str:
    """Strip optional markdown code fences around a JSON object."""
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1]
    return text


def _sanitize_affected_apps(candidates: list[str]) -> list[str]:
    """Deduplicate affected apps/domains while excluding native Shopify domains and `'unknown'`."""
    cleaned: list[str] = []
    seen_lower: set[str] = set()
    for raw in candidates:
        item = (raw or "").strip()
        if not item or item.lower() == "unknown":
            continue
        if is_native_shopify_domain(item):
            continue
        key = item.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            cleaned.append(item)
    return cleaned


def _collect_validated_broken_entries(
    audit: StoreAuditResult,
    incidents: list[DetectedIncident],
) -> list[dict[str, Any]]:
    """Return validated broken third-party script entries (guaranteed non-empty `url` & `device`)."""
    entries: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    for raw_script in audit.broken_scripts:
        s = sanitize_captured_script(raw_script, store_domain=audit.store_domain)
        if not (s.is_broken and s.is_third_party and s.url):
            continue
        if s.url in seen_urls:
            continue
        seen_urls.add(s.url)
        reason = s.failure_reason or (
            f"HTTP {s.status_code}" if s.status_code is not None else "Network request failed"
        )
        entries.append(
            {
                "url": s.url,
                "hostname": s.hostname,
                "status_code": s.status_code,
                "failure_reason": reason,
                "device": s.viewport.value,
                "app_name": s.app_name,
            }
        )

    if not entries:
        for inc in incidents:
            if inc.incident_type != IncidentType.BROKEN_THIRD_PARTY_SCRIPT:
                continue
            raw_list = (inc.evidence or {}).get("scripts")
            if not isinstance(raw_list, list):
                continue
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                if not url or url in seen_urls or is_native_shopify_domain(url):
                    continue
                seen_urls.add(url)
                host = str(item.get("hostname") or extract_hostname_from_url(url) or "")
                status_code = item.get("status_code")
                reason = str(
                    item.get("failure_reason")
                    or (f"HTTP {status_code}" if status_code is not None else "Network request failed")
                )
                device = str(
                    item.get("device")
                    or (inc.viewport.value if inc.viewport else "mobile")
                )
                entries.append(
                    {
                        "url": url,
                        "hostname": host,
                        "status_code": status_code,
                        "failure_reason": reason,
                        "device": device,
                        "app_name": item.get("app_name"),
                    }
                )

    return entries


def _resolve_all_hijack_hosts(
    audit: StoreAuditResult,
    incidents: list[DetectedIncident],
) -> list[str]:
    """Collect all real non-whitelisted checkout hijack hostnames (never `'unknown'`)."""
    hosts: list[str] = []

    def _push(candidate: str | None) -> None:
        host = extract_hostname_from_url(candidate)
        if host and host not in hosts:
            hosts.append(host)

    _push(audit.hijack_target_host)
    for vp in audit.viewport_results:
        _push(vp.hijack_target_host)
        for hop in vp.checkout_redirect_chain:
            if not hop.whitelisted:
                _push(hop.hostname or hop.url)

    for inc in incidents:
        if inc.incident_type != IncidentType.CHECKOUT_HIJACKING:
            continue
        _push(resolve_hijack_target_host((), [inc]))

    return hosts


def _build_evidence_context(
    audit: StoreAuditResult,
    incidents: list[DetectedIncident],
    security_diff: SecurityDiffResult | None,
    visual_diffs: dict[str, VisualDiffResult] | None,
) -> dict[str, Any]:
    """Build a compact, token-efficient evidence payload for the LLM."""
    deprecated_apps = audit.deprecated_script_tag_apps or deduplicate_deprecated_script_tags(
        audit.deprecated_script_tags,
        store_domain=audit.store_domain,
    )
    validated_broken = _collect_validated_broken_entries(audit, incidents)
    return {
        "store_domain": audit.store_domain,
        "store_url": audit.store_url,
        "status": audit.status.value,
        "checkout_hijack_detected": audit.checkout_hijack_detected,
        "hijack_target_host": audit.hijack_target_host,
        "duplicate_jquery_detected": audit.duplicate_jquery_detected,
        "incidents": [
            {
                "type": inc.incident_type.value,
                "severity": inc.severity.value,
                "viewport": inc.viewport.value if inc.viewport else None,
                "title": inc.title,
                "description": inc.description[:400],
                "evidence": inc.evidence,
            }
            for inc in incidents[:15]
        ],
        "deprecated_script_tag_apps_2027": [
            app.model_dump(mode="json") for app in deprecated_apps[:15]
        ],
        "broken_scripts": validated_broken[:10],
        "js_errors": [
            {
                "message": err.message[:300],
                "step": err.step.value,
                "viewport": err.viewport.value,
            }
            for err in audit.js_errors[:10]
        ],
        "script_mutations": (
            [m.model_dump(mode="json") for m in security_diff.mutations[:10]]
            if security_diff
            else []
        ),
        "visual_diffs": (
            {
                vp: {
                    "ssim_score": vd.ssim_score,
                    "threshold": vd.threshold,
                    "is_anomaly": vd.is_anomaly,
                    "changed_area_ratio": vd.changed_area_ratio,
                }
                for vp, vd in visual_diffs.items()
            }
            if visual_diffs
            else {}
        ),
    }


def build_deterministic_diagnostic(
    audit: StoreAuditResult,
    incidents: list[DetectedIncident],
    *,
    security_diff: SecurityDiffResult | None = None,
    visual_diffs: dict[str, VisualDiffResult] | None = None,
) -> AIDiagnosticReport:
    """Comprehensive rule-based Shopify diagnostic engine (zero external dependency)."""
    deprecated_apps = audit.deprecated_script_tag_apps or deduplicate_deprecated_script_tags(
        audit.deprecated_script_tags,
        store_domain=audit.store_domain,
    )
    validated_broken = _collect_validated_broken_entries(audit, incidents)

    # Filter out any stale broken-script / deprecated-tag incidents that failed validation
    effective_incidents = [
        inc
        for inc in incidents
        if not (
            inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT
            and not validated_broken
        )
        and not (
            inc.incident_type == IncidentType.SCRIPT_TAG_2027_DEPRECATED
            and not deprecated_apps
        )
    ]

    all_types = {inc.incident_type for inc in effective_incidents}
    highest_severity = max(
        (inc.severity for inc in effective_incidents),
        key=lambda sev: SEVERITY_RANK[sev],
        default=IncidentSeverity.MEDIUM,
    )

    raw_affected_apps: list[str] = []
    for app in deprecated_apps:
        raw_affected_apps.append(app.app_name or app.root_domain)
    for broken_item in validated_broken:
        raw_affected_apps.append(
            str(broken_item.get("app_name") or broken_item.get("hostname") or "")
        )
    if security_diff:
        for mut in security_diff.mutations:
            raw_affected_apps.append(mut.app_name or mut.hostname)
    raw_affected_apps.extend(_resolve_all_hijack_hosts(audit, effective_incidents))
    for inc in effective_incidents:
        ev_app = (inc.evidence or {}).get("app_name") or (inc.evidence or {}).get("hostname")
        if isinstance(ev_app, str):
            raw_affected_apps.append(ev_app)

    affected_apps_set = _sanitize_affected_apps(raw_affected_apps)

    summary_parts: list[str] = []
    impact_parts: list[str] = []
    cause_parts: list[str] = []
    remediation_steps: list[str] = []
    migration_plan: list[str] = []

    if IncidentType.CHECKOUT_HIJACKING in all_types or audit.checkout_hijack_detected:
        hijack_hosts = _resolve_all_hijack_hosts(audit, effective_incidents)
        host_str = ", ".join(hijack_hosts) if hijack_hosts else "an unauthorized external domain"
        summary_parts.append(
            f"CRITICAL Checkout Hijacking detected on {audit.store_domain}: "
            f"checkout redirected outside Shopify's official whitelist to {host_str}."
        )
        impact_parts.append(
            "Immediate risk of revenue theft, payment skimming (Magecart), PCI-DSS breach, "
            "and loss of shopper trust."
        )
        cause_parts.append(
            f"Clicking the Checkout CTA triggered main-frame navigation to non-whitelisted host(s): {host_str}."
        )
        remediation_steps.extend(
            [
                f"Immediately audit recently installed Shopify apps and theme files (`cart.liquid`, `theme.liquid`) for references to {host_str}.",
                "Revoke suspect custom app / collaborator API tokens in Shopify Admin > Settings > Users and permissions.",
                "Roll back your live theme to the last verified clean duplicate and re-run ScriptSentinel to confirm checkout stays on Shopify domains.",
            ]
        )

    if IncidentType.SCRIPT_HASH_MUTATION in all_types or (security_diff and security_diff.mutations):
        mut_count = len(security_diff.mutations) if security_diff else sum(
            1 for i in effective_incidents if i.incident_type == IncidentType.SCRIPT_HASH_MUTATION
        )
        mut_targets = (
            [m.app_name or m.hostname for m in security_diff.mutations[:3]]
            if security_diff
            else []
        )
        target_label = ", ".join(mut_targets) if mut_targets else "third-party script(s)"
        summary_parts.append(
            f"{mut_count} third-party script SHA-256 integrity mutation(s) detected ({target_label})."
        )
        impact_parts.append(
            "Silent vendor code changes or supply-chain tampering can inject skimmers or break Add-to-Cart/Checkout without notice."
        )
        cause_parts.append(
            f"Observed SHA-256 digest diverged from the previous verified snapshot for {target_label}."
        )
        remediation_steps.append(
            f"Verify with the vendor(s) ({target_label}) whether a planned script release occurred; if unconfirmed, disable the app embed immediately."
        )

    if IncidentType.CHECKOUT_FLOW_FAILURE in all_types:
        summary_parts.append(
            "The synthetic shopper journey failed to complete Add-to-Cart or reach Checkout."
        )
        impact_parts.append(
            "Shoppers may be blocked from purchasing, directly reducing conversion rate."
        )
        cause_parts.append(
            "Either the Add-to-Cart / Checkout button was unresponsive, obscured by an overlay, or failed to navigate."
        )
        remediation_steps.append(
            "Inspect the captured WebM replay to see which overlay, theme button selector, or cart drawer script blocked checkout progression."
        )

    if validated_broken:
        broken_labels = [
            f"{item['hostname'] or item['url']} ({item['failure_reason']}, {item['device']})"
            for item in validated_broken[:3]
        ]
        summary_parts.append(
            f"{len(validated_broken)} broken third-party script(s) failed to load: {', '.join(broken_labels)}."
        )
        impact_parts.append(
            "Orphaned script tags add network latency, console errors, and broken widgets from uninstalled apps."
        )
        cause_parts.append(
            "Uninstalled Shopify apps often leave dangling `<script>` tags in `theme.liquid` or legacy ScriptTag API registrations."
        )
        remediation_steps.append(
            "Remove leftover `<script>` snippets from `layout/theme.liquid` and snippets for uninstalled apps returning 404/410."
        )

    if IncidentType.SILENT_JS_ERROR in all_types or audit.js_errors:
        first_err = audit.js_errors[0].message[:140] if audit.js_errors else "Uncaught exception"
        err_count = len(audit.js_errors) or 1
        summary_parts.append(
            f"{err_count} uncaught JavaScript runtime error(s) observed during the buyer journey."
        )
        impact_parts.append(
            "Uncaught exceptions can silently break variant selectors, cart drawers, or tracking pixels."
        )
        cause_parts.append(f"Primary runtime exception: '{first_err}'.")
        remediation_steps.append(
            "Reproduce the error on the affected viewport (mobile/desktop) using DevTools and isolate the faulting theme or app script."
        )

    if IncidentType.DUPLICATE_JQUERY in all_types or audit.duplicate_jquery_detected:
        summary_parts.append("Multiple jQuery library instances were loaded concurrently.")
        impact_parts.append(
            "Duplicate jQuery bundles inflate mobile bundle weight and cause `$` namespace collisions."
        )
        cause_parts.append(
            "Both the theme and one or more third-party apps independently inject jQuery."
        )
        remediation_steps.append(
            "Consolidate to a single jQuery include in `theme.liquid` (or migrate legacy theme scripts to vanilla JS)."
        )

    if IncidentType.VISUAL_REGRESSION in all_types or (
        visual_diffs and any(v.is_anomaly for v in visual_diffs.values())
    ):
        anomalies = [
            f"{vp} (SSIM={vd.ssim_score:.3f} < {vd.threshold:.2f})"
            for vp, vd in (visual_diffs or {}).items()
            if vd.is_anomaly
        ]
        summary_parts.append(
            f"Visual layout regression detected via SSIM: {', '.join(anomalies) or 'below baseline threshold'}."
        )
        impact_parts.append(
            "Broken CSS, unstyled layouts, or blocking popups degrade shopper UX and mobile conversion."
        )
        cause_parts.append(
            "Structural similarity dropped significantly relative to the store's verified baseline screenshot."
        )
        remediation_steps.append(
            "Review the red-highlighted SSIM diff overlay against the store baseline and verify recent theme CSS or app embed changes."
        )

    if deprecated_apps:
        count_apps = len(deprecated_apps)
        total_files = sum(app.scripts_count for app in deprecated_apps)
        summary_parts.append(
            f"{count_apps} third-party application(s) ({total_files} JS file(s)) use legacy Shopify Script Tags (`?shop=...myshopify.com`) — deprecated on March 1, 2027."
        )
        impact_parts.append(
            "Legacy Script Tags will stop functioning after Shopify's March 1, 2027 cutoff and carry elevated maintenance/security debt."
        )
        seen_hints: set[str] = set()
        for app in deprecated_apps:
            app_label = app.app_name or app.root_domain
            hint = app.migration_hint or (
                "Enable this app's Theme App Extension in Online Store > Themes > Customize > App embeds, then remove the legacy ScriptTag."
            )
            step = f"{app_label}: {hint}"
            if step not in seen_hints:
                seen_hints.add(step)
                migration_plan.append(step)
        remediation_steps.append(
            "Begin migrating each detected `?shop=` Script Tag application to Shopify Theme App Extensions or Web Pixels ahead of March 1, 2027."
        )

    if not summary_parts:
        summary_parts.append(
            f"{len(effective_incidents)} storefront anomaly/anomalies detected on {audit.store_domain}."
        )
    if not impact_parts:
        impact_parts.append(
            "Detected storefront anomalies can negatively affect conversion rate, performance, or checkout integrity."
        )
    if not cause_parts:
        cause_parts.append(
            "Deterministic scanner checks flagged anomalous runtime or network behavior during the synthetic checkout journey."
        )
    if not remediation_steps:
        remediation_steps.append(
            "Review the attached incident evidence and WebM recording, resolve the underlying theme/app issue, and trigger a verification audit."
        )

    return AIDiagnosticReport(
        executive_summary=" ".join(summary_parts)[:1200],
        business_impact=" ".join(impact_parts)[:1000],
        root_cause=" ".join(cause_parts)[:1500],
        severity_assessment=highest_severity,
        affected_apps=affected_apps_set[:15],
        remediation_steps=remediation_steps[:10],
        script_tag_2027_action_plan=migration_plan[:15],
        confidence=0.85,
        provider="deterministic_fallback",
        used_fallback=True,
        invoked_ai=False,
    )


class AIDiagnosticsService:
    """Event-driven LiteLLM + Pydantic v2 diagnostic service with deterministic fallback."""

    def __init__(self, *, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def _resolve_api_key(self) -> str | None:
        """Select the configured API key corresponding to `settings.ai_model`."""
        model = (self._settings.ai_model or "").lower()
        if model.startswith("anthropic/") or "claude" in model:
            return self._settings.anthropic_api_key
        if model.startswith(("gemini/", "vertex_ai/")) or "gemini" in model:
            return self._settings.gemini_api_key
        if model.startswith("openai/") or "gpt" in model or "o1" in model or "o3" in model:
            return self._settings.openai_api_key
        return (
            self._settings.openai_api_key
            or self._settings.anthropic_api_key
            or self._settings.gemini_api_key
        )

    async def diagnose(
        self,
        audit: StoreAuditResult,
        *,
        security_diff: SecurityDiffResult | None = None,
        visual_diffs: dict[str, VisualDiffResult] | None = None,
        extra_incidents: list[DetectedIncident] | None = None,
    ) -> AIDiagnosticReport | None:
        """Generate a diagnostic report ONLY if an anomaly/mutation/visual regression occurred.

        Returns `None` on healthy, password-protected, or bot-challenged runs (zero AI cost).
        """
        if not should_invoke_diagnostics(
            audit,
            security_diff=security_diff,
            visual_diffs=visual_diffs,
            extra_incidents=extra_incidents,
        ):
            return None

        combined_incidents = list(audit.incidents)
        if extra_incidents:
            combined_incidents.extend(extra_incidents)
        if security_diff and security_diff.incidents:
            # Avoid duplicating mutations if already merged into extra_incidents
            existing_keys = {
                (i.incident_type, i.evidence.get("canonical_url"))
                for i in combined_incidents
            }
            for inc in security_diff.incidents:
                key = (inc.incident_type, inc.evidence.get("canonical_url"))
                if key not in existing_keys:
                    combined_incidents.append(inc)

        if not should_invoke_live_llm(
            audit,
            combined_incidents,
            security_diff=security_diff,
            visual_diffs=visual_diffs,
        ):
            logger.info(
                "ai_diagnostics_deterministic_only_non_critical",
                store_domain=audit.store_domain,
            )
            return build_deterministic_diagnostic(
                audit,
                combined_incidents,
                security_diff=security_diff,
                visual_diffs=visual_diffs,
            )

        api_key = self._resolve_api_key()
        if not api_key:
            logger.info(
                "ai_diagnostics_deterministic_fallback",
                reason="no_api_key_configured",
                store_domain=audit.store_domain,
            )
            return build_deterministic_diagnostic(
                audit,
                combined_incidents,
                security_diff=security_diff,
                visual_diffs=visual_diffs,
            )

        context_payload = _build_evidence_context(
            audit, combined_incidents, security_diff, visual_diffs
        )
        try:
            response = await asyncio.wait_for(
                litellm.acompletion(
                    model=self._settings.ai_model,
                    api_key=api_key,
                    temperature=0.1,
                    response_format={"type": "json_object"},
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": json.dumps(context_payload, ensure_ascii=False),
                        },
                    ],
                ),
                timeout=self._settings.ai_timeout_seconds,
            )
            raw_content = response.choices[0].message.content
            if not isinstance(raw_content, str) or not raw_content.strip():
                raise ValueError("LLM returned empty message content.")

            cleaned_json = _extract_json_block(raw_content)
            validated = AIDiagnosticPayload.model_validate_json(cleaned_json)
            sanitized_payload = validated.model_dump()
            sanitized_payload["affected_apps"] = _sanitize_affected_apps(
                validated.affected_apps
            )[:15]
            return AIDiagnosticReport(
                **sanitized_payload,
                provider=f"litellm:{self._settings.ai_model}",
                used_fallback=False,
                invoked_ai=True,
            )
        except Exception as exc:  # noqa: BLE001 — fail-safe deterministic fallback on any LLM/network/validation error
            logger.warning(
                "ai_diagnostics_llm_failed_using_fallback",
                model=self._settings.ai_model,
                error=str(exc),
                store_domain=audit.store_domain,
            )
            return build_deterministic_diagnostic(
                audit,
                combined_incidents,
                security_diff=security_diff,
                visual_diffs=visual_diffs,
            )

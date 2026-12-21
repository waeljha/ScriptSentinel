"""Single-source-of-truth storefront audit analyzer and deduplication engine.

Guarantees strict data consistency across:
1. KPI header counters (`deprecated_script_tags_count`, `broken_scripts_count`, `incidents_count`)
2. Confirmed `DetectedIncident` lists (never emitting 0-item or URL-less broken script incidents)
3. Deterministic & LLM diagnostic context (`ai_diagnostics.py`)
4. March 1, 2027 Shopify Script Tag inventory (excluding native Shopify domains, grouping by
   identified app or eTLD+1 root domain, and stripping 0-byte `EMPTY_SHA256` digests).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import urlparse

from app.scanner.fingerprints import FingerprintMatcher, get_fingerprint_matcher
from app.scanner.models import (
    EMPTY_SHA256,
    CapturedScript,
    CheckoutRedirectHop,
    DeprecatedScriptTagApp,
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
    normalize_sha256,
)
from app.scanner.ssrf_guard import (
    classify_third_party,
    extract_shop_query_param,
    is_native_shopify_domain,
)

# Common multi-part public suffixes (eTLD) for accurate offline eTLD+1 extraction
MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "net.br",
        "co.nz",
        "org.nz",
        "co.za",
        "com.mx",
        "com.sg",
        "com.hk",
        "co.kr",
        "co.in",
        "net.in",
        "com.tr",
        "com.ar",
        "com.co",
        "com.pl",
    }
)

BENIGN_ABORT_MARKERS: tuple[str, ...] = (
    "err_aborted",
    "ns_binding_aborted",
    "cancelled",
    "canceled",
)


def is_benign_navigation_abort(failure_reason: str | None) -> bool:
    """Return True if a Playwright `requestfailed` reason is a normal navigation cancellation."""
    if not failure_reason:
        return False
    lowered = failure_reason.strip().lower()
    return any(marker in lowered for marker in BENIGN_ABORT_MARKERS)


def extract_root_domain(host_or_url: str) -> str:
    """Extract the registrable root domain (eTLD+1) from a hostname or URL."""
    raw = (host_or_url or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    host = raw.rstrip(".")
    if not host:
        return ""

    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def extract_hostname_from_url(raw_url: str | None) -> str | None:
    """Extract a clean lowercase hostname from a URL or bare host, returning None if absent."""
    if not raw_url:
        return None
    candidate = raw_url.strip()
    if not candidate or candidate.lower() == "unknown":
        return None
    if "://" in candidate:
        host = (urlparse(candidate).hostname or "").strip().lower().rstrip(".")
        return host or None
    host = candidate.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
    return host if host and host != "unknown" else None


def resolve_hijack_target_host(
    redirect_chain: Sequence[CheckoutRedirectHop] = (),
    incidents: Sequence[DetectedIncident] = (),
) -> str | None:
    """Resolve the true non-whitelisted checkout target hostname (never `'unknown'`)."""
    for hop in redirect_chain:
        if not hop.whitelisted:
            host = extract_hostname_from_url(hop.hostname) or extract_hostname_from_url(hop.url)
            if host:
                return host

    for inc in incidents:
        if inc.incident_type != IncidentType.CHECKOUT_HIJACKING:
            continue
        ev = inc.evidence or {}
        for key in ("hijack_target_host", "hostname", "redirect_url"):
            val = ev.get(key)
            if isinstance(val, str):
                host = extract_hostname_from_url(val)
                if host:
                    return host
        blocked = ev.get("blocked_destinations")
        if isinstance(blocked, list):
            for entry in blocked:
                if isinstance(entry, dict):
                    host = extract_hostname_from_url(
                        str(entry.get("hostname") or "")
                    ) or extract_hostname_from_url(str(entry.get("url") or ""))
                    if host:
                        return host
    return None


def sanitize_captured_script(
    script: CapturedScript,
    *,
    store_domain: str = "",
    fingerprints: FingerprintMatcher | None = None,
) -> CapturedScript:
    """Enforce native Shopify exclusion, `EMPTY_SHA256` nulling, and failure reason defaults."""
    host = extract_hostname_from_url(script.hostname) or extract_hostname_from_url(script.url) or ""
    native_shopify = is_native_shopify_domain(host or script.url)

    is_third_party = script.is_third_party
    if native_shopify:
        is_third_party = False
    elif store_domain:
        is_third_party = classify_third_party(script.url, store_domain)

    shop_param = None if native_shopify or not is_third_party else (
        script.shop_param or extract_shop_query_param(script.url)
    )
    is_script_tag_2027 = bool(is_third_party and not native_shopify and shop_param)

    # Normalize empty-buffer SHA-256 to None
    clean_sha256 = normalize_sha256(script.sha256)
    if script.sha256 and script.sha256.strip().lower() == EMPTY_SHA256:
        clean_sha256 = None

    # Benign navigation cancellations are never broken scripts
    is_broken = bool(script.is_broken and is_third_party)
    failure_reason = script.failure_reason
    if is_broken and is_benign_navigation_abort(failure_reason):
        is_broken = False
        failure_reason = None
    elif is_broken and not failure_reason:
        failure_reason = (
            f"HTTP {script.status_code}"
            if script.status_code is not None
            else "Network request failed"
        )

    app_name = script.app_name
    app_category = script.app_category
    migration_hint = script.migration_hint
    if is_third_party and not app_name:
        matcher = fingerprints or get_fingerprint_matcher()
        fp = matcher.match(script.url)
        if fp is not None:
            app_name = fp.app_name
            app_category = app_category or fp.category
            migration_hint = migration_hint or fp.migration_guidance

    return script.model_copy(
        update={
            "hostname": host,
            "sha256": clean_sha256,
            "is_third_party": is_third_party,
            "is_script_tag_2027": is_script_tag_2027,
            "shop_param": shop_param,
            "is_broken": is_broken,
            "failure_reason": failure_reason,
            "app_name": app_name,
            "app_category": app_category,
            "migration_hint": migration_hint,
        }
    )


def deduplicate_deprecated_script_tags(
    scripts: Iterable[CapturedScript],
    *,
    store_domain: str = "",
    hash_changed_urls: set[str] | None = None,
) -> list[DeprecatedScriptTagApp]:
    """Group March 1, 2027 legacy Script Tags by identified Shopify app or eTLD+1 root domain.

    Native Shopify domains (`cdn.shopify.com`, `*.shopify.com`, `*.shopifycdn.com`, etc.)
    are strictly excluded.
    """
    matcher = get_fingerprint_matcher()
    eligible: list[CapturedScript] = []
    for raw in scripts:
        s = sanitize_captured_script(raw, store_domain=store_domain, fingerprints=matcher)
        if s.is_script_tag_2027 and s.is_third_party and not is_native_shopify_domain(s.hostname):
            eligible.append(s)

    if not eligible:
        return []

    # Map root_domain -> known app metadata so sibling subdomains merge cleanly into one app
    app_meta_by_root: dict[str, tuple[str, str | None, str | None]] = {}
    for s in eligible:
        root = extract_root_domain(s.hostname or s.url)
        if root and s.app_name and root not in app_meta_by_root:
            app_meta_by_root[root] = (s.app_name, s.app_category, s.migration_hint)

    grouped: dict[str, dict[str, Any]] = {}
    for s in eligible:
        root = extract_root_domain(s.hostname or s.url) or s.hostname
        resolved_name = s.app_name
        resolved_cat = s.app_category
        resolved_hint = s.migration_hint
        if not resolved_name and root in app_meta_by_root:
            resolved_name, fallback_cat, fallback_hint = app_meta_by_root[root]
            resolved_cat = resolved_cat or fallback_cat
            resolved_hint = resolved_hint or fallback_hint

        group_key = resolved_name.strip().lower() if resolved_name else root
        bucket = grouped.get(group_key)
        if bucket is None:
            bucket = {
                "group_key": group_key,
                "app_name": resolved_name,
                "root_domain": root,
                "app_category": resolved_cat,
                "hostnames": [],
                "script_urls": [],
                "viewports": [],
                "sha256": None,
                "hash_changed": False,
                "shop_param": s.shop_param,
                "migration_hint": resolved_hint,
            }
            grouped[group_key] = bucket

        if s.hostname and s.hostname not in bucket["hostnames"]:
            bucket["hostnames"].append(s.hostname)
        if s.url and s.url not in bucket["script_urls"]:
            bucket["script_urls"].append(s.url)
        if s.viewport not in bucket["viewports"]:
            bucket["viewports"].append(s.viewport)
        if bucket["sha256"] is None and s.sha256 is not None:
            bucket["sha256"] = s.sha256
        if not bucket["app_category"] and resolved_cat:
            bucket["app_category"] = resolved_cat
        if not bucket["migration_hint"] and resolved_hint:
            bucket["migration_hint"] = resolved_hint
        if not bucket["shop_param"] and s.shop_param:
            bucket["shop_param"] = s.shop_param
        if hash_changed_urls and s.url in hash_changed_urls:
            bucket["hash_changed"] = True

    return [
        DeprecatedScriptTagApp(
            group_key=b["group_key"],
            app_name=b["app_name"],
            root_domain=b["root_domain"],
            app_category=b["app_category"],
            hostnames=b["hostnames"],
            script_urls=b["script_urls"],
            scripts_count=len(b["script_urls"]),
            viewports=b["viewports"],
            sha256=b["sha256"],
            hash_changed=b["hash_changed"],
            shop_param=b["shop_param"],
            migration_hint=b["migration_hint"],
        )
        for b in grouped.values()
    ]


def build_broken_script_incident(
    broken_scripts: Sequence[CapturedScript],
    *,
    viewport: ViewportProfile | None = None,
    devices_by_url: dict[str, list[str]] | None = None,
) -> DetectedIncident | None:
    """Build a validated `BROKEN_THIRD_PARTY_SCRIPT` incident iff `broken_scripts` is non-empty."""
    valid = [s for s in broken_scripts if s.is_broken and s.is_third_party and bool(s.url)]
    if not valid:
        return None

    evidence_items: list[dict[str, Any]] = []
    summary_labels: list[str] = []
    for s in valid:
        reason = s.failure_reason or (
            f"HTTP {s.status_code}" if s.status_code is not None else "Network request failed"
        )
        device = viewport.value if viewport is not None else s.viewport.value
        devices = (
            devices_by_url.get(s.url, [device])
            if devices_by_url is not None
            else [device]
        )
        evidence_items.append(
            {
                "url": s.url,
                "hostname": s.hostname,
                "status_code": s.status_code,
                "failure_reason": reason,
                "device": device,
                "devices": devices,
                "app_name": s.app_name,
            }
        )
        if len(summary_labels) < 3:
            summary_labels.append(f"{s.url} ({reason}, { '/'.join(devices) })")

    return DetectedIncident(
        incident_type=IncidentType.BROKEN_THIRD_PARTY_SCRIPT,
        severity=IncidentSeverity.MEDIUM,
        title=(
            f"{len(valid)} scripts tiers en erreur détectés"
            if len(valid) > 1
            else "1 script tiers en erreur détecté"
        ),
        description=(
            f"{len(valid)} script(s) tiers n'ont pas pu se charger : "
            f"{'; '.join(summary_labels)}."
        ),
        viewport=viewport,
        evidence={"scripts": evidence_items},
    )


def build_deprecated_script_tags_incident(
    apps: Sequence[DeprecatedScriptTagApp],
    *,
    viewport: ViewportProfile | None = None,
) -> DetectedIncident | None:
    """Build a deduplicated March 1, 2027 Script Tag incident iff `apps` is non-empty."""
    if not apps:
        return None

    total_files = sum(app.scripts_count for app in apps)
    app_labels = [app.app_name or app.root_domain for app in apps[:5]]
    return DetectedIncident(
        incident_type=IncidentType.SCRIPT_TAG_2027_DEPRECATED,
        severity=IncidentSeverity.HIGH,
        title=(
            f"{len(apps)} applications avec anciens Shopify Script Tags (échéance 1er mars 2027)"
            if len(apps) > 1
            else "1 application avec ancien Shopify Script Tag (échéance 1er mars 2027)"
        ),
        description=(
            f"{len(apps)} application(s) tierce(s) ({total_files} fichiers JS : "
            f"{', '.join(app_labels)}) utilisent encore `?shop=...myshopify.com` et devront migrer "
            f"vers Theme App Extensions ou Web Pixels avant le 1er mars 2027."
        ),
        viewport=viewport,
        evidence={
            "applications_count": len(apps),
            "total_script_files": total_files,
            "applications": [app.model_dump(mode="json") for app in apps],
        },
    )


def reconcile_store_audit(audit: StoreAuditResult) -> StoreAuditResult:
    """Single-source-of-truth reconciler ensuring counters, scripts, and incidents never diverge."""
    if audit.status in {ScanStatus.PASSWORD_PROTECTED, ScanStatus.BOT_CHALLENGE}:
        return audit

    matcher = get_fingerprint_matcher()
    store_domain = audit.store_domain

    # 1. Sanitize per-viewport scripts & collect cross-viewport URL outcomes
    sanitized_viewports: list[ViewportScanResult] = []
    succeeded_urls: set[str] = set()
    devices_for_broken_url: dict[str, list[str]] = {}

    for vp in audit.viewport_results:
        clean_vp_scripts = [
            sanitize_captured_script(s, store_domain=store_domain, fingerprints=matcher)
            for s in vp.scripts
        ]
        for s in clean_vp_scripts:
            if not s.is_broken and s.status_code is not None and 200 <= s.status_code < 400:
                succeeded_urls.add(s.url)
        vp_hijack_host = vp.hijack_target_host or resolve_hijack_target_host(
            vp.checkout_redirect_chain, vp.incidents
        )
        sanitized_viewports.append(
            vp.model_copy(
                update={
                    "scripts": clean_vp_scripts,
                    "hijack_target_host": vp_hijack_host,
                }
            )
        )

    # Support synthetic/stubbed StoreAuditResult where `audit.scripts` was supplied directly
    source_scripts: list[CapturedScript] = []
    if any(vp.scripts for vp in sanitized_viewports):
        for vp in sanitized_viewports:
            source_scripts.extend(vp.scripts)
    else:
        source_scripts = [
            sanitize_captured_script(s, store_domain=store_domain, fingerprints=matcher)
            for s in audit.scripts
        ]
        for s in source_scripts:
            if not s.is_broken and s.status_code is not None and 200 <= s.status_code < 400:
                succeeded_urls.add(s.url)

    # 2. Deduplicate scripts across viewports with deterministic broken/healthy resolution
    scripts_by_url: dict[str, CapturedScript] = {}
    for s in source_scripts:
        # Drop transient network-abort (`status_code is None`) if the same URL succeeded on another viewport
        effective = s
        if effective.is_broken and effective.status_code is None and effective.url in succeeded_urls:
            continue

        if effective.is_broken and effective.is_third_party and effective.url:
            devs = devices_for_broken_url.setdefault(effective.url, [])
            if effective.viewport.value not in devs:
                devs.append(effective.viewport.value)

        existing = scripts_by_url.get(effective.url)
        if existing is None or (
            existing.is_broken
            and not effective.is_broken
            and existing.status_code is None
        ):
            scripts_by_url[effective.url] = effective
        elif not existing.is_broken and effective.is_broken and effective.status_code is not None:
            # Explicit HTTP 404/410/5xx on one viewport must remain visible in broken_scripts
            scripts_by_url[effective.url] = effective
        elif existing.sha256 is None and effective.sha256 is not None:
            scripts_by_url[effective.url] = effective

    all_scripts = list(scripts_by_url.values())
    validated_broken = [
        s for s in all_scripts if s.is_broken and s.is_third_party and bool(s.url)
    ]
    validated_deprecated = [
        s
        for s in all_scripts
        if s.is_script_tag_2027
        and s.is_third_party
        and not is_native_shopify_domain(s.hostname)
    ]
    deprecated_apps = deduplicate_deprecated_script_tags(
        validated_deprecated, store_domain=store_domain
    )

    # 3. Reconcile incidents from the single source of truth
    raw_incidents = (
        [inc for vp in sanitized_viewports for inc in vp.incidents]
        if sanitized_viewports and any(vp.incidents for vp in sanitized_viewports)
        else list(audit.incidents)
    )

    reconciled_incidents: list[DetectedIncident] = []
    for inc in raw_incidents:
        # Broken scripts & March 2027 Script Tags are rebuilt below from validated lists
        if inc.incident_type in {
            IncidentType.BROKEN_THIRD_PARTY_SCRIPT,
            IncidentType.SCRIPT_TAG_2027_DEPRECATED,
        }:
            continue

        if inc.incident_type == IncidentType.CHECKOUT_HIJACKING:
            vp_match = next(
                (vp for vp in sanitized_viewports if vp.viewport == inc.viewport),
                None,
            )
            target_host = resolve_hijack_target_host(
                vp_match.checkout_redirect_chain if vp_match else (),
                [inc],
            )
            updated_ev = dict(inc.evidence or {})
            if target_host:
                updated_ev["hijack_target_host"] = target_host
                updated_ev.setdefault("hostname", target_host)
            reconciled_incidents.append(inc.model_copy(update={"evidence": updated_ev}))
        else:
            reconciled_incidents.append(inc)

    deprecated_inc = build_deprecated_script_tags_incident(
        deprecated_apps,
        viewport=(
            deprecated_apps[0].viewports[0]
            if len(deprecated_apps) == 1 and len(deprecated_apps[0].viewports) == 1
            else None
        ),
    )
    if deprecated_inc is not None:
        reconciled_incidents.append(deprecated_inc)

    broken_inc = build_broken_script_incident(
        validated_broken,
        viewport=(
            validated_broken[0].viewport
            if len(validated_broken) == 1
            and len(devices_for_broken_url.get(validated_broken[0].url, [])) <= 1
            else None
        ),
        devices_by_url=devices_for_broken_url,
    )
    if broken_inc is not None:
        reconciled_incidents.append(broken_inc)

    hijack_detected = audit.checkout_hijack_detected or any(
        vp.checkout_hijack_detected for vp in sanitized_viewports
    ) or any(inc.incident_type == IncidentType.CHECKOUT_HIJACKING for inc in reconciled_incidents)

    primary_hijack_host = audit.hijack_target_host or next(
        (vp.hijack_target_host for vp in sanitized_viewports if vp.hijack_target_host),
        None,
    ) or resolve_hijack_target_host((), reconciled_incidents)

    overall_status = audit.status
    if overall_status not in {
        ScanStatus.PASSWORD_PROTECTED,
        ScanStatus.BOT_CHALLENGE,
        ScanStatus.ERROR,
    }:
        overall_status = (
            ScanStatus.INCIDENT_DETECTED if reconciled_incidents else ScanStatus.HEALTHY
        )

    return audit.model_copy(
        update={
            "status": overall_status,
            "viewport_results": sanitized_viewports,
            "scripts": all_scripts,
            "deprecated_script_tags": validated_deprecated,
            "deprecated_script_tag_apps": deprecated_apps,
            "deprecated_script_tags_files_count": len(validated_deprecated),
            "broken_scripts": validated_broken,
            "checkout_hijack_detected": hijack_detected,
            "hijack_target_host": primary_hijack_host,
            "incidents": reconciled_incidents,
        }
    )

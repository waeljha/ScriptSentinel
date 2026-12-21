"""Live CSP header extraction, cross-referencing against real violations, and minimal PR patch generator."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlparse

import httpx

from app.db.csp_models import CspTriageStatus, CspViolationGroup
from app.db.models import Store
from app.scanner.models import ObservedCspHeaders
from app.scanner.ssrf_guard import SSRFGuard
from app.services.csp_analyzer import CspPrAnalysisResult, analyze_csp_change, parse_csp_policy
from app.services.csp_normalizer import sanitize_url

_NONCE_RE = re.compile(r"'nonce-[^'\s]+'", re.IGNORECASE)

_FETCH_FALLBACK_DIRECTIVES: frozenset[str] = frozenset(
    {
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "font-src",
        "connect-src",
        "media-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
        "object-src",
    }
)


@dataclass(slots=True)
class PatchAdditionItem:
    """Minimal safe origin addition proposed for one CSP directive."""

    directive: str
    source_to_add: str
    violation_group_id: str
    occurrences_count: int
    reason: str


@dataclass(slots=True)
class PatchManualActionItem:
    """Violation that must NOT be auto-whitelisted and needs safe code/config hardening."""

    directive: str
    blocked_resource: str
    violation_group_id: str
    occurrences_count: int
    recommendation: str


@dataclass(slots=True)
class CspPatchSuggestion:
    """Cross-referenced production CSP policy + minimal patch proposal ready for a Pull Request."""

    observed_mode: Literal["enforce", "report-only", "none"]
    enforce_header: str | None
    report_only_header: str | None
    reporting_endpoints: str | None
    captured_at: datetime | None
    base_policy: str
    suggested_policy: str
    has_changes: bool
    active_violations_considered: int
    already_covered_count: int
    proposed_additions: list[PatchAdditionItem] = field(default_factory=list)
    manual_actions: list[PatchManualActionItem] = field(default_factory=list)
    unified_diff: str = ""
    analysis: CspPrAnalysisResult | None = None
    pr_markdown: str = ""


def sanitize_csp_header_value(raw: str | None) -> str | None:
    """Normalize whitespace and redact per-request nonces before persisting a CSP header."""
    if not raw or not raw.strip():
        return None
    compact = " ".join(raw.split())
    redacted = _NONCE_RE.sub("'nonce-<redacted>'", compact)
    return redacted[:8192]


def extract_csp_headers_from_mapping(
    headers: Mapping[str, str],
    *,
    source_url: str | None = None,
    captured_at: datetime | None = None,
) -> ObservedCspHeaders | None:
    """Extract sanitized CSP & Reporting-Endpoints headers case-insensitively from HTTP headers."""
    lowered = {k.strip().lower(): v for k, v in headers.items() if isinstance(v, str)}
    enforce = sanitize_csp_header_value(lowered.get("content-security-policy"))
    report_only = sanitize_csp_header_value(lowered.get("content-security-policy-report-only"))
    reporting = sanitize_csp_header_value(
        lowered.get("reporting-endpoints") or lowered.get("report-to")
    )
    if not any((enforce, report_only, reporting)):
        return None

    clean_url, _, _ = sanitize_url(source_url or "", collapse_ids=False)
    return ObservedCspHeaders(
        enforce_header=enforce,
        report_only_header=report_only,
        reporting_endpoints=reporting,
        source_url=clean_url,
        captured_at=captured_at or datetime.now(UTC),
    )


async def fetch_live_csp_headers(
    url: str,
    *,
    ssrf_guard: SSRFGuard,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> ObservedCspHeaders:
    """Perform an SSRF-guarded HTTPS GET to capture live production CSP headers for a project."""
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; ScriptSentinel-CSP-Probe/1.0)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }
    if http_transport is not None:
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            transport=http_transport,
        ) as client:
            resp = await ssrf_guard.safe_get(url, client=client, headers=headers, timeout=10.0)
    else:
        resp = await ssrf_guard.safe_get(url, headers=headers, timeout=10.0)

    now = datetime.now(UTC)
    extracted = extract_csp_headers_from_mapping(
        resp.headers, source_url=str(resp.url), captured_at=now
    )
    if extracted is not None:
        return extracted
    clean_url, _, _ = sanitize_url(str(resp.url), collapse_ids=False)
    return ObservedCspHeaders(
        enforce_header=None,
        report_only_header=None,
        reporting_endpoints=None,
        source_url=clean_url,
        captured_at=now,
    )


def _extract_safe_origin(blocked_resource: str, *, project_domain: str) -> tuple[str | None, str | None]:
    """Return `(safe_source, manual_recommendation)` for a normalized blocked resource."""
    res = blocked_resource.strip()
    lower = res.lower()

    if lower == "inline":
        return (
            None,
            "Évitez 'unsafe-inline' : déplacez le code inline dans un fichier externe ou ajoutez un nonce/hash SHA-256.",
        )
    if lower in {"eval", "wasm-eval"}:
        return (
            None,
            "Évitez 'unsafe-eval' : supprimez eval()/new Function() ou remplacez la bibliothèque concernée.",
        )
    if lower in {"data:", "blob:", "filesystem:", "about"}:
        return (
            None,
            f"Vérifiez si la source `{lower}` est indispensable (préférez des assets HTTPS hébergés pour script-src/object-src).",
        )
    if lower.startswith(("chrome-extension:", "moz-extension:", "safari-extension:", "safari-web-extension:")):
        return (
            None,
            "Extension navigateur côté visiteur : marquez ce groupe comme « Ignoré » plutôt que de modifier votre CSP.",
        )

    parsed = urlparse(res)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "http":
        return (
            None,
            f"Origine HTTP non chiffrée (`{res}`) : migrez la ressource vers HTTPS avant de l'autoriser dans la CSP.",
        )
    if scheme in {"https", "wss"} and host:
        if host == project_domain.lower() and scheme == "https":
            return "'self'", None
        port_suffix = ""
        if parsed.port is not None and parsed.port != 443:
            port_suffix = f":{parsed.port}"
        return f"{scheme}://{host}{port_suffix}", None

    return (
        None,
        f"Ressource atypique (`{res}`) : vérifiez sa légitimité manuellement avant de l'ajouter à la politique.",
    )


def _source_matches_origin(allowed_source: str, candidate_origin: str, *, project_domain: str) -> bool:
    src = allowed_source.strip().lower()
    cand = candidate_origin.strip().lower()
    if src == cand:
        return True
    if src == "*":
        return True
    if cand == "'self'" and src in {"'self'", f"https://{project_domain.lower()}"}:
        return True
    if cand.startswith("https://"):
        cand_host = cand.removeprefix("https://").split(":", 1)[0]
        if src == "https:":
            return True
        if src == cand_host or src == f"https://{cand_host}":
            return True
        if src.startswith("https://*."):
            suffix = src.removeprefix("https://*.")
            return cand_host.endswith(f".{suffix}")
        if src.startswith("*."):
            suffix = src.removeprefix("*.")
            return cand_host.endswith(f".{suffix}")
    return False


def _is_source_already_allowed(
    policy_map: dict[str, list[str]],
    *,
    directive: str,
    candidate: str,
    project_domain: str,
) -> bool:
    effective_list = policy_map.get(directive)
    if effective_list is None and directive.endswith(("-elem", "-attr")):
        parent = directive.rsplit("-", 1)[0]
        effective_list = policy_map.get(parent)
    if effective_list is None and directive in _FETCH_FALLBACK_DIRECTIVES:
        effective_list = policy_map.get("default-src")
    if not effective_list:
        return False
    return any(
        _source_matches_origin(s, candidate, project_domain=project_domain)
        for s in effective_list
    )


def _format_csp_policy(policy_map: dict[str, list[str]]) -> str:
    parts: list[str] = []
    for directive, sources in policy_map.items():
        if sources:
            parts.append(f"{directive} {' '.join(sources)}")
        else:
            parts.append(directive)
    return "; ".join(parts)


def build_csp_patch_suggestion(
    *,
    store: Store,
    groups: list[CspViolationGroup],
    collector_url: str,
) -> CspPatchSuggestion:
    """Cross-reference live observed CSP headers with active violation groups and build a minimal PR patch."""
    enforce = store.observed_csp_header
    report_only = store.observed_csp_report_only_header
    reporting = store.observed_reporting_endpoints

    if enforce:
        observed_mode: Literal["enforce", "report-only", "none"] = "enforce"
        header_name = "Content-Security-Policy"
        base_policy = enforce
    elif report_only:
        observed_mode = "report-only"
        header_name = "Content-Security-Policy-Report-Only"
        base_policy = report_only
    else:
        observed_mode = "none"
        header_name = "Content-Security-Policy-Report-Only"
        base_policy = ""

    base_map = parse_csp_policy(base_policy)
    suggested_map: dict[str, list[str]] = {d: list(srcs) for d, srcs in base_map.items()}
    if not suggested_map:
        suggested_map = {
            "default-src": ["'self'"],
            "object-src": ["'none'"],
            "base-uri": ["'self'"],
        }

    active_groups = [
        g
        for g in groups
        if g.status in {CspTriageStatus.NEW.value, CspTriageStatus.INVESTIGATING.value}
    ]

    additions: list[PatchAdditionItem] = []
    manual_actions: list[PatchManualActionItem] = []
    already_covered = 0

    for grp in active_groups:
        candidate, manual_hint = _extract_safe_origin(
            grp.blocked_resource, project_domain=store.domain
        )
        if candidate is None:
            manual_actions.append(
                PatchManualActionItem(
                    directive=grp.effective_directive,
                    blocked_resource=grp.blocked_resource,
                    violation_group_id=str(grp.id),
                    occurrences_count=grp.occurrences_count,
                    recommendation=manual_hint
                    or "Action manuelle requise avant d'élargir la politique CSP.",
                )
            )
            continue

        target_directive = grp.effective_directive
        if target_directive.endswith(("-elem", "-attr")) and target_directive not in suggested_map:
            parent_dir = target_directive.rsplit("-", 1)[0]
            if parent_dir in suggested_map or parent_dir in {"script-src", "style-src"}:
                target_directive = parent_dir

        if _is_source_already_allowed(
            base_map,
            directive=target_directive,
            candidate=candidate,
            project_domain=store.domain,
        ):
            already_covered += 1
            continue

        if target_directive not in suggested_map:
            inherited = list(suggested_map.get("default-src", ["'self'"]))
            suggested_map[target_directive] = [s for s in inherited if s != "'none'"] or ["'self'"]

        if candidate not in suggested_map[target_directive]:
            if suggested_map[target_directive] == ["'none'"]:
                suggested_map[target_directive] = [candidate]
            else:
                suggested_map[target_directive].append(candidate)
            additions.append(
                PatchAdditionItem(
                    directive=target_directive,
                    source_to_add=candidate,
                    violation_group_id=str(grp.id),
                    occurrences_count=grp.occurrences_count,
                    reason=(
                        f"Autorise uniquement l'origine `{candidate}` observée "
                        f"{grp.occurrences_count}× sur `{grp.effective_directive}`."
                    ),
                )
            )

    # Ensure reporting directives stay attached to ScriptSentinel collector
    if "report-uri" not in suggested_map:
        suggested_map["report-uri"] = [collector_url]
    if "report-to" not in suggested_map:
        suggested_map["report-to"] = ["csp-endpoint"]

    suggested_policy = _format_csp_policy(suggested_map)
    has_changes = suggested_policy != base_policy
    analysis = analyze_csp_change(
        base_policy=base_policy or None,
        head_policy=suggested_policy,
    )

    unified_diff = (
        f"- {header_name}: {base_policy}\n+ {header_name}: {suggested_policy}"
        if base_policy
        else f"+ {header_name}: {suggested_policy}"
    )

    md_lines = [
        f"## Patch CSP minimal proposé — {store.name} (`{store.domain}`)",
        "",
        f"- **Mode observé en production :** `{observed_mode}`",
        (
            f"- **Groupes actifs analysés :** {len(active_groups)} "
            f"({len(additions)} ajout(s) minimal(aux), {already_covered} déjà couvert(s), "
            f"{len(manual_actions)} action(s) manuelle(s))"
        ),
        f"- **Verdict sécurité du diff :** `{analysis.verdict.upper()}` — {analysis.summary}",
        "",
        "### Diff d'en-tête CSP proposé",
        "```diff",
        unified_diff,
        "```",
        "",
    ]
    if additions:
        md_lines.append("### Origines ajoutées (principe du moindre privilège)")
        for item in additions:
            md_lines.append(f"- `{item.directive}` ← `{item.source_to_add}` ({item.reason})")
        md_lines.append("")
    if manual_actions:
        md_lines.append("### Actions manuelles recommandées (non ajoutées automatiquement)")
        for m in manual_actions:
            md_lines.append(
                f"- `{m.directive}` (`{m.blocked_resource}`, {m.occurrences_count}×) : {m.recommendation}"
            )
        md_lines.append("")

    md_lines.append(
        "_Généré par ScriptSentinel en croisant l'en-tête CSP observé en production avec "
        "les violations réelles collectées. Vérifiez le diff avant fusion._"
    )

    return CspPatchSuggestion(
        observed_mode=observed_mode,
        enforce_header=enforce,
        report_only_header=report_only,
        reporting_endpoints=reporting,
        captured_at=store.observed_csp_captured_at,
        base_policy=base_policy,
        suggested_policy=suggested_policy,
        has_changes=has_changes,
        active_violations_considered=len(active_groups),
        already_covered_count=already_covered,
        proposed_additions=additions,
        manual_actions=manual_actions,
        unified_diff=unified_diff,
        analysis=analysis,
        pr_markdown="\n".join(md_lines),
    )

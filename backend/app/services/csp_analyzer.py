"""Concrete CSP policy parser, directive diff engine, and security linter for PR checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

FindingSeverity = Literal["critical", "high", "medium", "low"]
CheckVerdict = Literal["pass", "warn", "fail"]

_CSP_HEADER_QUOTED_RE = re.compile(
    r"(?i)(?:content-security-policy(?:-report-only)?)\s*[\"']?\s*[:=,]\s*\"([^\r\n\"]+)\""
)
_CSP_HEADER_RAW_RE = re.compile(
    r"(?i)(?:content-security-policy(?:-report-only)?)\s*[:=]\s*([^\r\n]+)"
)
_CSP_VALUE_OBJECT_RE = re.compile(
    r"(?i)value[\"']?\s*:\s*\"([^\r\n\"]+(?:default-src|script-src|frame-ancestors|connect-src)[^\r\n\"]*)\""
)


@dataclass(slots=True)
class DirectiveDiffItem:
    """Change observed on a single CSP directive between base and head policies."""

    directive: str
    status: Literal["added", "removed", "modified"]
    added_sources: list[str] = field(default_factory=list)
    removed_sources: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CspFinding:
    """Actionable security or reliability finding detected in a CSP change."""

    rule_id: str
    severity: FindingSeverity
    directive: str
    title: str
    detail: str
    recommendation: str


@dataclass(slots=True)
class CspPrAnalysisResult:
    """Structured result of evaluating CSP changes for a pull request."""

    verdict: CheckVerdict
    summary: str
    base_directives_count: int
    head_directives_count: int
    directive_changes: list[DirectiveDiffItem] = field(default_factory=list)
    findings: list[CspFinding] = field(default_factory=list)
    markdown_comment: str = ""


def parse_csp_policy(policy: str | None) -> dict[str, list[str]]:
    """Parse a raw CSP header string into `{directive: [ordered unique sources]}`."""
    if not policy or not policy.strip():
        return {}
    result: dict[str, list[str]] = {}
    for raw_chunk in policy.split(";"):
        chunk = raw_chunk.strip()
        if not chunk:
            continue
        tokens = chunk.split()
        if not tokens:
            continue
        directive = tokens[0].lower()
        sources: list[str] = []
        seen: set[str] = set()
        for tok in tokens[1:]:
            norm = tok.lower() if tok.startswith("'") and tok.endswith("'") else tok
            if norm not in seen:
                seen.add(norm)
                sources.append(norm)
        if directive not in result:
            result[directive] = sources
    return result


def extract_csp_policies_from_diff(diff_text: str) -> tuple[str | None, str | None]:
    """Extract `(base_policy, head_policy)` from a unified git diff touching CSP headers."""
    removed_policies: list[str] = []
    added_policies: list[str] = []
    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("---", "+++", "@@")):
            continue
        if not raw_line or raw_line[0] not in {"-", "+"}:
            continue
        sign = raw_line[0]
        content = raw_line[1:]
        match = (
            _CSP_HEADER_QUOTED_RE.search(content)
            or _CSP_VALUE_OBJECT_RE.search(content)
            or _CSP_HEADER_RAW_RE.search(content)
        )
        if not match:
            continue
        candidate = match.group(1).strip().rstrip(",")
        if len(candidate) >= 2 and candidate[0] == candidate[-1] and candidate[0] in {'"', "'"}:
            candidate = candidate[1:-1].strip()
        candidate = candidate.rstrip(";").strip()
        if (
            ";" not in candidate
            and "-src" not in candidate.lower()
            and "frame-ancestors" not in candidate.lower()
        ):
            continue
        if sign == "-":
            removed_policies.append(candidate)
        else:
            added_policies.append(candidate)

    base_policy = removed_policies[-1] if removed_policies else None
    head_policy = added_policies[-1] if added_policies else None
    return base_policy, head_policy


def _evaluate_findings(
    *,
    base_map: dict[str, list[str]],
    head_map: dict[str, list[str]],
    changes: list[DirectiveDiffItem],
) -> list[CspFinding]:
    findings: list[CspFinding] = []
    added_by_dir: dict[str, set[str]] = {c.directive: set(c.added_sources) for c in changes}

    # 1. Dangerous script/default directive relaxations introduced in head
    for directive in ("script-src", "script-src-elem", "default-src"):
        head_sources = set(head_map.get(directive, []))
        newly_added = added_by_dir.get(directive, set())
        if "'unsafe-inline'" in newly_added and not any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'"))
            for s in head_sources
        ):
            findings.append(
                CspFinding(
                    rule_id="csp_added_unsafe_inline",
                    severity="critical" if directive.startswith("script-src") else "high",
                    directive=directive,
                    title=f"Ajout de 'unsafe-inline' dans {directive}",
                    detail="Autorise l'exécution de scripts inline arbitraires et annule une grande partie de la protection XSS.",
                    recommendation="Préférez un nonce par requête ou un hash SHA-256 pour les scripts légitimes.",
                )
            )
        if "'unsafe-eval'" in newly_added:
            findings.append(
                CspFinding(
                    rule_id="csp_added_unsafe_eval",
                    severity="high",
                    directive=directive,
                    title=f"Ajout de 'unsafe-eval' dans {directive}",
                    detail="Autorise eval() et new Function(), facilitant l'exploitation de failles XSS DOM.",
                    recommendation="Supprimez 'unsafe-eval' ou isolez les bibliothèques qui l'exigent.",
                )
            )
        for broad in ("*", "https:", "http:", "data:"):
            if broad in newly_added:
                findings.append(
                    CspFinding(
                        rule_id="csp_added_broad_source",
                        severity="critical" if broad in {"*", "http:", "data:"} else "high",
                        directive=directive,
                        title=f"Source trop large `{broad}` ajoutée dans {directive}",
                        detail=f"La source `{broad}` permet le chargement depuis presque n'importe quelle origine.",
                        recommendation="Remplacez la source générique par les domaines HTTPS exacts nécessaires.",
                    )
                )

    # 2. Insecure http:// source added in any directive
    for change in changes:
        http_sources = [s for s in change.added_sources if s.lower().startswith("http://")]
        if http_sources:
            findings.append(
                CspFinding(
                    rule_id="csp_added_http_source",
                    severity="high",
                    directive=change.directive,
                    title=f"Origine HTTP non chiffrée dans {change.directive}",
                    detail=f"Source(s) en clair détectée(s) : {', '.join(http_sources[:3])}.",
                    recommendation="Utilisez exclusivement des origines `https://`.",
                )
            )

    # 3. Overly broad frame-ancestors
    if "*" in added_by_dir.get("frame-ancestors", set()):
        findings.append(
            CspFinding(
                rule_id="csp_broad_frame_ancestors",
                severity="high",
                directive="frame-ancestors",
                title="frame-ancestors autorise toutes les origines (*)",
                detail="Expose l'application au clickjacking depuis n'importe quel site tiers.",
                recommendation="Restreignez `frame-ancestors` à `'none'` ou `'self'`.",
            )
        )

    # 4. Removal of reporting directive
    had_reporting = "report-to" in base_map or "report-uri" in base_map
    has_reporting = "report-to" in head_map or "report-uri" in head_map
    if had_reporting and not has_reporting and head_map:
        findings.append(
            CspFinding(
                rule_id="csp_removed_reporting",
                severity="medium",
                directive="report-to",
                title="Directives de collecte CSP supprimées",
                detail="Ni `report-to` ni `report-uri` n'apparaissent dans la nouvelle politique.",
                recommendation="Conservez `report-uri` et `report-to` vers votre collecteur ScriptSentinel.",
            )
        )

    # 5. Missing defense-in-depth directives when head policy exists
    if head_map:
        if "object-src" not in head_map and "'none'" not in head_map.get("default-src", []):
            findings.append(
                CspFinding(
                    rule_id="csp_missing_object_src",
                    severity="low",
                    directive="object-src",
                    title="Directive `object-src 'none'` absente",
                    detail="Sans `object-src 'none'`, les balises `<object>`/`<embed>` héritent de `default-src`.",
                    recommendation="Ajoutez `object-src 'none'` à la politique.",
                )
            )
        if "base-uri" not in head_map:
            findings.append(
                CspFinding(
                    rule_id="csp_missing_base_uri",
                    severity="low",
                    directive="base-uri",
                    title="Directive `base-uri` absente",
                    detail="Une injection `<base href=...>` peut rediriger les URLs relatives de scripts.",
                    recommendation="Ajoutez `base-uri 'self'` ou `base-uri 'none'`.",
                )
            )

    return findings


def _render_pr_markdown(
    *,
    verdict: CheckVerdict,
    summary: str,
    changes: list[DirectiveDiffItem],
    findings: list[CspFinding],
) -> str:
    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}[verdict]
    lines = [
        f"## {icon} ScriptSentinel — Contrôle CSP de la Pull Request",
        "",
        f"**Verdict :** `{verdict.upper()}` — {summary}",
        "",
    ]

    if changes:
        lines.append("### Changements de directives CSP")
        lines.append("| Directive | État | Sources ajoutées | Sources retirées |")
        lines.append("|---|---|---|---|")
        for ch in changes:
            added = ", ".join(f"`{s}`" for s in ch.added_sources) or "—"
            removed = ", ".join(f"`{s}`" for s in ch.removed_sources) or "—"
            lines.append(f"| `{ch.directive}` | {ch.status} | {added} | {removed} |")
        lines.append("")

    if findings:
        lines.append("### Points d'attention détectés")
        for f in findings:
            lines.append(
                f"- **[{f.severity.upper()}]** `{f.directive}` — {f.title}  \n"
                f"  {f.detail} *Action :* {f.recommendation}"
            )
        lines.append("")
    else:
        lines.append("Aucun problème de sécurité CSP majeur détecté sur ce diff.")
        lines.append("")

    lines.append(
        "_Note : cette analyse vérifie la syntaxe et les changements statiques de politique CSP ; "
        "les violations en trafic réel sont suivies en continu via le collecteur ScriptSentinel._"
    )
    return "\n".join(lines)


def analyze_csp_change(
    *,
    base_policy: str | None = None,
    head_policy: str | None = None,
    diff_text: str | None = None,
) -> CspPrAnalysisResult:
    """Compare base & head CSP policies (or parse a unified git diff) and build a PR report."""
    effective_base = base_policy
    effective_head = head_policy
    if diff_text and (effective_base is None and effective_head is None):
        effective_base, effective_head = extract_csp_policies_from_diff(diff_text)

    base_map = parse_csp_policy(effective_base)
    head_map = parse_csp_policy(effective_head)

    if not base_map and not head_map:
        summary = "Aucun changement d'en-tête Content-Security-Policy détecté dans ce diff."
        return CspPrAnalysisResult(
            verdict="pass",
            summary=summary,
            base_directives_count=0,
            head_directives_count=0,
            directive_changes=[],
            findings=[],
            markdown_comment=_render_pr_markdown(
                verdict="pass", summary=summary, changes=[], findings=[]
            ),
        )

    all_directives = list(dict.fromkeys([*base_map.keys(), *head_map.keys()]))
    changes: list[DirectiveDiffItem] = []
    for directive in all_directives:
        b_list = base_map.get(directive)
        h_list = head_map.get(directive)
        if b_list is None and h_list is not None:
            changes.append(
                DirectiveDiffItem(directive=directive, status="added", added_sources=list(h_list))
            )
        elif b_list is not None and h_list is None:
            changes.append(
                DirectiveDiffItem(directive=directive, status="removed", removed_sources=list(b_list))
            )
        elif b_list is not None and h_list is not None:
            b_set, h_set = set(b_list), set(h_list)
            added = [s for s in h_list if s not in b_set]
            removed = [s for s in b_list if s not in h_set]
            if added or removed:
                changes.append(
                    DirectiveDiffItem(
                        directive=directive,
                        status="modified",
                        added_sources=added,
                        removed_sources=removed,
                    )
                )

    findings = _evaluate_findings(base_map=base_map, head_map=head_map, changes=changes)
    severities = {f.severity for f in findings}
    if "critical" in severities or "high" in severities:
        verdict: CheckVerdict = "fail"
    elif "medium" in severities:
        verdict = "warn"
    else:
        verdict = "pass"

    if not changes:
        summary = f"Politique CSP inchangée ({len(head_map)} directives), {len(findings)} remarque(s)."
    else:
        summary = (
            f"{len(changes)} directive(s) CSP modifiée(s), "
            f"{len(findings)} point(s) d'attention ({verdict.upper()})."
        )

    md = _render_pr_markdown(
        verdict=verdict, summary=summary, changes=changes, findings=findings
    )
    return CspPrAnalysisResult(
        verdict=verdict,
        summary=summary,
        base_directives_count=len(base_map),
        head_directives_count=len(head_map),
        directive_changes=changes,
        findings=findings,
        markdown_comment=md,
    )

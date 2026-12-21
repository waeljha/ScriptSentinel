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


class DiagnosticIssue(BaseModel):
    """Évaluation structurée d'un problème détecté (vue simple + détails dépliables)."""

    id: str = Field(min_length=2, max_length=80)
    title: str = Field(min_length=3, max_length=240)
    severity: IncidentSeverity
    risk_score: int = Field(ge=1, le=10)
    urgency: str = Field(min_length=2, max_length=120)
    impact_area: str = Field(min_length=2, max_length=120)
    effort: str = Field(min_length=2, max_length=120)
    simple_summary: str = Field(min_length=5, max_length=600)
    business_impact: str = Field(min_length=5, max_length=600)
    technical_cause: str = Field(min_length=5, max_length=900)
    affected_items: list[str] = Field(default_factory=list)
    remediation_steps: list[str] = Field(default_factory=list)
    technical_details: list[str] = Field(default_factory=list)


class DiagnosticOverallAssessment(BaseModel):
    """Évaluation globale simple du niveau de risque de la boutique."""

    verdict: str = Field(min_length=3, max_length=160)
    risk_score: int = Field(ge=1, le=10)
    urgency: str = Field(min_length=2, max_length=120)
    sales_impact: str = Field(min_length=3, max_length=240)
    issue_count: int = Field(ge=0)


class AIDiagnosticPayload(BaseModel):
    """Strict JSON schema expected from the LLM (validated via Pydantic v2)."""

    executive_summary: str = Field(min_length=10, max_length=1200)
    business_impact: str = Field(min_length=10, max_length=1000)
    root_cause: str = Field(min_length=10, max_length=1500)
    severity_assessment: IncidentSeverity
    affected_apps: list[str] = Field(default_factory=list)
    remediation_steps: list[str] = Field(min_length=1, max_length=10)
    script_tag_2027_action_plan: list[str] = Field(default_factory=list)
    overall_assessment: DiagnosticOverallAssessment | None = None
    issues: list[DiagnosticIssue] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class AIDiagnosticReport(AIDiagnosticPayload):
    """Persisted & API-facing diagnostic report with provider telemetry."""

    provider: str
    used_fallback: bool
    invoked_ai: bool


SYSTEM_PROMPT = """Tu es l'ingénieur principal sécurité et fiabilité Shopify de ScriptSentinel.
Analyse les preuves d'audit fournies (redirections checkout, mutations SHA-256,
Script Tags Shopify obsolètes `?shop=...myshopify.com` avant le 1er mars 2027,
scripts cassés 404/410/ORB, erreurs JS, doublons jQuery, régression visuelle SSIM).

Rédige TOUTE ta réponse en FRANÇAIS CLAIR ET SIMPLE, compréhensible par un e-commerçant non technique,
tout en gardant les noms d'apps et domaines exacts dans les détails techniques.

Retourne UNIQUEMENT un objet JSON valide correspondant exactement à ce schéma :
{
  "executive_summary": "1 à 2 phrases simples en français résumant la situation et le risque principal.",
  "business_impact": "Impact concret sur les ventes, la vitesse, la sécurité ou la conformité 2027 en français simple.",
  "root_cause": "Cause technique claire en français citant les domaines, apps ou erreurs exacts.",
  "severity_assessment": "critical" | "high" | "medium" | "low",
  "affected_apps": ["liste des applications ou domaines impliqués"],
  "remediation_steps": ["étapes concrètes et ordonnées en français que le marchand peut suivre"],
  "script_tag_2027_action_plan": ["étapes de migration des Script Tags ?shop= avant le 1er mars 2027"],
  "confidence": 0.85
}
Ne mets ni balises markdown ni commentaire autour du JSON."""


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


def _humanize_failure_reason_fr(reason: str) -> str:
    """Traduire une erreur réseau/HTTP technique en explication simple en français."""
    raw = (reason or "").strip()
    upper = raw.upper()
    if "ERR_BLOCKED_BY_ORB" in upper:
        return "bloqué par la sécurité du navigateur (ERR_BLOCKED_BY_ORB)"
    if "ERR_BLOCKED_BY_CLIENT" in upper:
        return "bloqué par un filtre navigateur (ERR_BLOCKED_BY_CLIENT)"
    if "ERR_NAME_NOT_RESOLVED" in upper:
        return "domaine introuvable — service arrêté ou supprimé"
    if "TIMED_OUT" in upper or "TIMEOUT" in upper:
        return "serveur trop lent ou inaccessible (délai dépassé)"
    if "ERR_CONNECTION_REFUSED" in upper:
        return "connexion refusée par le serveur tiers"
    if "ERR_CERT" in upper or "ERR_SSL" in upper:
        return "certificat de sécurité SSL invalide"
    if "404" in upper or "410" in upper:
        return f"fichier introuvable ({raw}) — application probablement désinstallée"
    if "403" in upper:
        return "accès refusé par le serveur tiers (HTTP 403)"
    if upper.startswith("HTTP 5"):
        return f"erreur interne du serveur tiers ({raw})"
    if not raw or raw.lower() == "network request failed":
        return "échec de chargement réseau"
    return raw


def _device_label_fr(device: str) -> str:
    low = (device or "").strip().lower()
    if low == "mobile":
        return "mobile"
    if low == "desktop":
        return "ordinateur"
    return low or "mobile"


def _compute_overall_assessment(
    issues: list[DiagnosticIssue],
    highest_severity: IncidentSeverity,
) -> DiagnosticOverallAssessment:
    """Compute a plain-French overall risk verdict & score from individual issues."""
    max_score = max((issue.risk_score for issue in issues), default=4)
    issue_count = len(issues)

    if highest_severity == IncidentSeverity.CRITICAL or max_score >= 9:
        return DiagnosticOverallAssessment(
            verdict="Action immédiate requise",
            risk_score=max_score,
            urgency="Immédiate (aujourd'hui)",
            sales_impact="Élevé — risque direct sur les paiements ou les commandes",
            issue_count=issue_count,
        )
    if highest_severity == IncidentSeverity.HIGH or max_score >= 7:
        return DiagnosticOverallAssessment(
            verdict="À corriger rapidement",
            risk_score=max_score,
            urgency="Sous 7 jours",
            sales_impact="Modéré à élevé — sécurité ou continuité Shopify à sécuriser",
            issue_count=issue_count,
        )
    if highest_severity == IncidentSeverity.MEDIUM or max_score >= 5:
        return DiagnosticOverallAssessment(
            verdict="Points d'attention à planifier",
            risk_score=max_score,
            urgency="Sous 30 jours",
            sales_impact="Modéré — ralentissements, erreurs ou mise en conformité 2027",
            issue_count=issue_count,
        )
    return DiagnosticOverallAssessment(
        verdict="Risque faible — à surveiller",
        risk_score=max_score,
        urgency="Non urgente",
        sales_impact="Faible — aucun blocage immédiat du parcours d'achat",
        issue_count=issue_count,
    )


def build_deterministic_diagnostic(
    audit: StoreAuditResult,
    incidents: list[DetectedIncident],
    *,
    security_diff: SecurityDiffResult | None = None,
    visual_diffs: dict[str, VisualDiffResult] | None = None,
) -> AIDiagnosticReport:
    """Moteur de diagnostic Shopify déterministe en français simple avec évaluation par problème."""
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
    issues: list[DiagnosticIssue] = []

    if IncidentType.CHECKOUT_HIJACKING in all_types or audit.checkout_hijack_detected:
        hijack_hosts = _resolve_all_hijack_hosts(audit, effective_incidents)
        host_str = ", ".join(hijack_hosts) if hijack_hosts else "un domaine externe non autorisé"
        issue_steps = [
            f"Vérifier immédiatement les apps récemment installées et les fichiers du thème (`cart.liquid`, `theme.liquid`) pour supprimer toute référence à {host_str}.",
            "Révoquer les accès suspects dans Shopify Admin > Paramètres > Utilisateurs et autorisations.",
            "Restaurer la dernière version propre du thème puis relancer un audit ScriptSentinel pour confirmer que le paiement reste bien sur Shopify.",
        ]
        summary_parts.append(
            f"Alerte critique : le bouton de paiement de {audit.store_domain} redirige vers un site externe non autorisé ({host_str})."
        )
        impact_parts.append(
            "Risque immédiat de détournement de paiement, vol de cartes bancaires et perte de confiance client."
        )
        cause_parts.append(
            f"Le clic sur le bouton de paiement déclenche une redirection hors liste blanche Shopify vers : {host_str}."
        )
        remediation_steps.extend(issue_steps)
        issues.append(
            DiagnosticIssue(
                id="checkout_hijacking",
                title="Redirection suspecte hors du paiement Shopify",
                severity=IncidentSeverity.CRITICAL,
                risk_score=10,
                urgency="Immédiate (aujourd'hui)",
                impact_area="Sécurité & paiements",
                effort="30 min à 1 h",
                simple_summary=(
                    f"Au clic sur le paiement, le visiteur est envoyé vers un domaine externe non autorisé ({host_str}) au lieu du checkout officiel Shopify."
                ),
                business_impact=(
                    "Critique : vos clients peuvent être détournés vers une fausse page de paiement, avec un risque direct de perte de ventes et de fraude."
                ),
                technical_cause=(
                    f"Navigation principale détectée vers un domaine hors liste blanche Shopify : {host_str}."
                ),
                affected_items=_sanitize_affected_apps(hijack_hosts),
                remediation_steps=issue_steps,
                technical_details=[f"Domaine externe détecté : {h}" for h in hijack_hosts],
            )
        )

    if IncidentType.SCRIPT_HASH_MUTATION in all_types or (security_diff and security_diff.mutations):
        mut_count = len(security_diff.mutations) if security_diff else sum(
            1 for i in effective_incidents if i.incident_type == IncidentType.SCRIPT_HASH_MUTATION
        )
        mut_targets = (
            [m.app_name or m.hostname for m in security_diff.mutations[:5]]
            if security_diff
            else []
        )
        target_label = ", ".join(mut_targets[:3]) if mut_targets else "un ou plusieurs scripts externes"
        issue_steps = [
            f"Vérifier auprès de l'éditeur ({target_label}) s'il s'agit d'une mise à jour officielle.",
            "Si la modification n'est pas confirmée, désactiver immédiatement l'application dans le thème Shopify.",
        ]
        summary_parts.append(
            f"{mut_count} script(s) externe(s) ont changé de code sans prévenir ({target_label})."
        )
        impact_parts.append(
            "Une modification silencieuse d'un script tiers peut casser le panier ou introduire un code malveillant."
        )
        cause_parts.append(
            f"L'empreinte de sécurité SHA-256 a changé par rapport au dernier audit validé pour {target_label}."
        )
        remediation_steps.append(issue_steps[0])
        issues.append(
            DiagnosticIssue(
                id="script_hash_mutation",
                title=f"{mut_count} script(s) tiers modifié(s) depuis le dernier contrôle",
                severity=IncidentSeverity.HIGH,
                risk_score=8,
                urgency="Sous 24 à 48 h",
                impact_area="Sécurité & intégrité du code",
                effort="15 à 30 min",
                simple_summary=(
                    f"Le code chargé par {target_label} n'est plus identique à la version précédente enregistrée."
                ),
                business_impact=(
                    "Élevé : il peut s'agir d'une simple mise à jour de l'éditeur, mais aussi d'une anomalie ou d'une compromission qui peut perturber les achats."
                ),
                technical_cause=(
                    f"Divergence d'empreinte cryptographique SHA-256 détectée sur {mut_count} script(s) ({target_label})."
                ),
                affected_items=_sanitize_affected_apps(mut_targets),
                remediation_steps=issue_steps,
                technical_details=(
                    [
                        f"{m.app_name or m.hostname} : SHA-256 modifié ({m.size_delta_bytes:+d} octets)"
                        for m in security_diff.mutations[:5]
                    ]
                    if security_diff
                    else []
                ),
            )
        )

    if IncidentType.CHECKOUT_FLOW_FAILURE in all_types:
        issue_steps = [
            "Regarder la vidéo WebM capturée pour voir ce qui bloque le bouton (pop-up, bannière cookies, tiroir panier ou bouton inactif).",
            "Tester un achat complet sur mobile puis corriger le script ou la pop-up qui gêne le passage en caisse.",
        ]
        summary_parts.append(
            "Le parcours d'achat testé n'a pas réussi à atteindre la page de paiement."
        )
        impact_parts.append(
            "Certains visiteurs risquent d'être bloqués avant de payer, ce qui fait baisser directement vos ventes."
        )
        cause_parts.append(
            "Le bouton d'ajout au panier ou de paiement n'a pas répondu, était masqué par une fenêtre ou n'a pas redirigé."
        )
        remediation_steps.append(issue_steps[0])
        issues.append(
            DiagnosticIssue(
                id="checkout_flow_failure",
                title="Blocage détecté dans le parcours d'achat",
                severity=IncidentSeverity.CRITICAL,
                risk_score=9,
                urgency="Immédiate (aujourd'hui)",
                impact_area="Conversion & commandes",
                effort="30 min à 1 h",
                simple_summary=(
                    "Notre robot acheteur n'a pas pu ajouter un produit au panier ou accéder à la page de paiement jusqu'au bout."
                ),
                business_impact=(
                    "Critique : si vos clients rencontrent le même blocage, ils abandonnent leur panier sans pouvoir commander."
                ),
                technical_cause=(
                    "Échec de l'étape d'ajout au panier ou de redirection vers le checkout Shopify (bouton masqué, erreur JS ou overlay)."
                ),
                affected_items=[],
                remediation_steps=issue_steps,
                technical_details=[],
            )
        )

    if validated_broken:
        broken_hosts = _sanitize_affected_apps(
            [str(item.get("app_name") or item.get("hostname") or "") for item in validated_broken]
        )
        broken_short = ", ".join(broken_hosts[:3]) if broken_hosts else "des domaines externes"
        broken_details = [
            f"{item['hostname'] or item['url']} ({_device_label_fr(str(item['device']))}) — {_humanize_failure_reason_fr(str(item['failure_reason']))}"
            for item in validated_broken[:8]
        ]
        issue_steps = [
            "Ouvrir Shopify Admin > Boutique en ligne > Thèmes > Modifier le code, puis vérifier `layout/theme.liquid` et les snippets associés aux domaines listés.",
            "Supprimer les balises `<script>` restantes d'applications désinstallées ou réparer l'intégration de l'application concernée (ex. chat ou outil marketing).",
            "Relancer un audit pour vérifier que plus aucun script ne reste en erreur.",
        ]
        plural_script = "scripts externes ne se chargent plus" if len(validated_broken) > 1 else "script externe ne se charge plus"
        summary_parts.append(
            f"{len(validated_broken)} {plural_script} ({broken_short})."
        )
        impact_parts.append(
            "Des scripts en erreur ralentissent le chargement de la boutique et peuvent empêcher certains widgets (chat, suivi) de s'afficher."
        )
        cause_parts.append(
            f"Des appels de scripts tiers échouent au chargement ({'; '.join(broken_details[:2])}), souvent à cause d'une app désinstallée ou mal configurée."
        )
        remediation_steps.append(
            "Nettoyer dans `layout/theme.liquid` les scripts d'applications désinstallées ou corriger les scripts tiers bloqués."
        )
        issues.append(
            DiagnosticIssue(
                id="broken_scripts",
                title=(
                    f"{len(validated_broken)} scripts externes en erreur"
                    if len(validated_broken) > 1
                    else "1 script externe en erreur"
                ),
                severity=IncidentSeverity.MEDIUM,
                risk_score=6,
                urgency="Sous 7 à 14 jours",
                impact_area="Vitesse & stabilité",
                effort="15 à 30 min",
                simple_summary=(
                    f"Votre boutique tente de charger {len(validated_broken)} fichier(s) externe(s) ({broken_short}) qui échouent ou sont bloqués par le navigateur."
                ),
                business_impact=(
                    "Modéré : cela ne bloque pas directement le paiement, mais ralentit l'ouverture des pages sur mobile et peut casser un module (comme le chat client)."
                ),
                technical_cause=(
                    "Une application désinstallée a probablement laissé un morceau de code `<script>` dans le thème, ou le serveur externe renvoie une réponse rejetée par le navigateur."
                ),
                affected_items=broken_hosts,
                remediation_steps=issue_steps,
                technical_details=broken_details,
            )
        )

    if IncidentType.SILENT_JS_ERROR in all_types or audit.js_errors:
        first_err = audit.js_errors[0].message[:140] if audit.js_errors else "Exception JavaScript non gérée"
        err_count = len(audit.js_errors) or 1
        issue_steps = [
            "Ouvrir la boutique dans Chrome/Edge (F12 > onglet Console) sur le format concerné pour reproduire l'erreur.",
            "Identifier le fichier du thème ou de l'application responsable et corriger ou désactiver le script défectueux.",
        ]
        summary_parts.append(
            f"{err_count} erreur(s) JavaScript silencieuse(s) détectée(s) pendant la navigation."
        )
        impact_parts.append(
            "Ces erreurs invisibles peuvent bloquer le choix des variantes (taille, couleur), le tiroir panier ou le suivi publicitaire."
        )
        cause_parts.append(f"Erreur principale détectée : « {first_err} ».")
        remediation_steps.append(
            "Corriger les erreurs JavaScript visibles dans la console navigateur sur les pages produit et panier."
        )
        issues.append(
            DiagnosticIssue(
                id="js_errors",
                title=f"{err_count} erreur(s) JavaScript pendant la navigation",
                severity=IncidentSeverity.MEDIUM,
                risk_score=5,
                urgency="Sous 14 jours",
                impact_area="Expérience d'achat & suivi",
                effort="30 min",
                simple_summary=(
                    f"{err_count} erreur(s) technique(s) se sont produites en arrière-plan pendant le test de votre boutique."
                ),
                business_impact=(
                    "Modéré : l'utilisateur ne voit pas toujours l'erreur, mais un bouton, une option produit ou un pixel marketing peut ne plus fonctionner correctement."
                ),
                technical_cause=f"Exception JavaScript non interceptée : « {first_err} ».",
                affected_items=[],
                remediation_steps=issue_steps,
                technical_details=[
                    f"[{_device_label_fr(err.viewport.value)} • {err.step.value}] {err.message[:160]}"
                    for err in audit.js_errors[:5]
                ],
            )
        )

    if IncidentType.DUPLICATE_JQUERY in all_types or audit.duplicate_jquery_detected:
        issue_steps = [
            "Vérifier `layout/theme.liquid` et les snippets pour ne garder qu'un seul chargement de jQuery.",
            "Mettre à jour ou remplacer les anciennes extensions qui réinjectent leur propre copie de jQuery.",
        ]
        summary_parts.append("La bibliothèque jQuery est chargée plusieurs fois en parallèle.")
        impact_parts.append(
            "Charger plusieurs versions de jQuery alourdit le site sur mobile et peut créer des conflits entre scripts."
        )
        cause_parts.append(
            "Le thème et au moins une application tierce chargent chacun leur propre version de jQuery."
        )
        remediation_steps.append(
            "Ne conserver qu'une seule version de jQuery dans le thème pour alléger le chargement mobile."
        )
        issues.append(
            DiagnosticIssue(
                id="duplicate_jquery",
                title="Bibliothèque jQuery chargée en double",
                severity=IncidentSeverity.LOW,
                risk_score=4,
                urgency="À planifier",
                impact_area="Vitesse mobile",
                effort="30 min",
                simple_summary=(
                    "Votre boutique charge plusieurs copies de la même bibliothèque technique (jQuery) sur la même page."
                ),
                business_impact=(
                    "Faible à modéré : alourdit inutilement les pages sur mobile et peut parfois provoquer des bugs d'affichage."
                ),
                technical_cause=(
                    "Conflit de chargement entre jQuery inclus par le thème Shopify et celui injecté par une application."
                ),
                affected_items=[],
                remediation_steps=issue_steps,
                technical_details=[],
            )
        )

    if IncidentType.VISUAL_REGRESSION in all_types or (
        visual_diffs and any(v.is_anomaly for v in visual_diffs.values())
    ):
        anomalies = [
            f"{_device_label_fr(vp)} (similarité {vd.ssim_score * 100:.1f}% < seuil {vd.threshold * 100:.0f}%)"
            for vp, vd in (visual_diffs or {}).items()
            if vd.is_anomaly
        ]
        issue_steps = [
            "Comparer la capture finale et la zone surlignée en rouge dans la section Preuve Vidéo & Visuelle.",
            "Vérifier les dernières modifications CSS, bannières ou pop-ups qui décalent ou masquent la page.",
        ]
        summary_parts.append(
            f"Changement visuel important détecté ({', '.join(anomalies) or 'sous le seuil de référence'})."
        )
        impact_parts.append(
            "Un décalage d'affichage, un CSS cassé ou une pop-up envahissante dégrade l'expérience client et la conversion."
        )
        cause_parts.append(
            "L'apparence de la page diffère nettement de la capture de référence validée."
        )
        remediation_steps.append(
            "Vérifier le comparatif visuel SSIM pour confirmer si le changement d'affichage est volontaire ou dû à un bug."
        )
        issues.append(
            DiagnosticIssue(
                id="visual_regression",
                title="Changement visuel important détecté sur la page",
                severity=IncidentSeverity.HIGH,
                risk_score=7,
                urgency="Sous 48 h",
                impact_area="Affichage & conversion",
                effort="15 à 30 min",
                simple_summary=(
                    "L'affichage de votre boutique a sensiblement changé par rapport à la référence enregistrée."
                ),
                business_impact=(
                    "Élevé si non voulu : une mise en page cassée ou une pop-up bloquante fait fuir les visiteurs sur mobile."
                ),
                technical_cause=(
                    f"Baisse de similarité visuelle (SSIM) constatée : {', '.join(anomalies) or 'écart significatif'}."
                ),
                affected_items=[],
                remediation_steps=issue_steps,
                technical_details=anomalies,
            )
        )

    if deprecated_apps:
        count_apps = len(deprecated_apps)
        total_files = sum(app.scripts_count for app in deprecated_apps)
        app_names = _sanitize_affected_apps([app.app_name or app.root_domain for app in deprecated_apps])
        plural_apps = "applications utilisent" if count_apps > 1 else "application utilise"
        summary_parts.append(
            f"{count_apps} {plural_apps} encore l'ancien format Shopify Script Tags ({total_files} fichiers JS), qui sera arrêté le 1er mars 2027."
        )
        impact_parts.append(
            "Ces applications cesseront de fonctionner automatiquement après le 1er mars 2027 si elles ne sont pas migrées vers le nouveau format Shopify."
        )
        cause_parts.append(
            f"{count_apps} application(s) tiers s'injectent encore via `?shop=...myshopify.com` (ancien mécanisme ScriptTag API de Shopify)."
        )
        seen_hints: set[str] = set()
        for app in deprecated_apps:
            app_label = app.app_name or app.root_domain
            hint = app.migration_hint or (
                "Activer l'App Embed dans Boutique en ligne > Thèmes > Personnaliser > Intégrations d'applications, puis retirer l'ancien ScriptTag."
            )
            step = f"{app_label} : {hint}"
            if step not in seen_hints:
                seen_hints.add(step)
                migration_plan.append(step)
        issue_steps = [
            "Ouvrir Shopify Admin > Boutique en ligne > Thèmes > Personnaliser > onglet Intégrations d'applications (App embeds).",
            "Pour chaque application listée dans le tableau ci-dessous, activer sa version moderne (Theme App Extension ou Web Pixel) puis désactiver l'ancien script.",
            "Désinstaller ou nettoyer les applications que vous n'utilisez plus afin d'alléger la boutique.",
        ]
        remediation_steps.append(
            f"Planifier la migration des {count_apps} application(s) vers les Theme App Extensions ou Web Pixels avant le 1er mars 2027."
        )
        issues.append(
            DiagnosticIssue(
                id="script_tags_2027",
                title=(
                    f"{count_apps} applications à migrer avant le 1er mars 2027"
                    if count_apps > 1
                    else "1 application à migrer avant le 1er mars 2027"
                ),
                severity=IncidentSeverity.HIGH,
                risk_score=6,
                urgency="À planifier (avant mars 2027)",
                impact_area="Conformité Shopify 2027",
                effort="30 min à 2 h",
                simple_summary=(
                    f"{count_apps} application(s) de votre boutique ({total_files} fichiers JS) utilisent une ancienne méthode Shopify qui sera désactivée le 1er mars 2027."
                ),
                business_impact=(
                    "Pas de coupure immédiate aujourd'hui, mais un vrai risque à moyen terme : après le 1er mars 2027, ces outils (avis, chat, pub, tracking) s'arrêteront net si vous ne les migrez pas."
                ),
                technical_cause=(
                    "Ces scripts sont injectés via l'ancienne API Shopify ScriptTag (`?shop=...myshopify.com`) au lieu des Theme App Extensions ou Web Pixels modernes."
                ),
                affected_items=app_names,
                remediation_steps=issue_steps,
                technical_details=[
                    f"{app.app_name or app.root_domain} — {app.scripts_count} fichier(s) JS ({', '.join(app.hostnames[:2]) or app.root_domain})"
                    for app in deprecated_apps[:10]
                ],
            )
        )

    if not summary_parts:
        summary_parts.append(
            f"{len(effective_incidents)} anomalie(s) détectée(s) sur {audit.store_domain}."
        )
    if not impact_parts:
        impact_parts.append(
            "Les anomalies détectées peuvent réduire la vitesse de la boutique ou gêner le parcours d'achat."
        )
    if not cause_parts:
        cause_parts.append(
            "Le contrôle automatique a relevé un comportement anormal pendant la simulation d'achat."
        )
    if not remediation_steps:
        remediation_steps.append(
            "Consulter la vidéo WebM et les détails ci-dessous, corriger l'élément en cause puis relancer un audit de vérification."
        )
    if not issues:
        issues.append(
            DiagnosticIssue(
                id="general_anomaly",
                title=f"{len(effective_incidents) or 1} anomalie(s) détectée(s) sur la boutique",
                severity=highest_severity,
                risk_score=5,
                urgency="Sous 7 jours",
                impact_area="Stabilité boutique",
                effort="15 à 30 min",
                simple_summary=summary_parts[0],
                business_impact=impact_parts[0],
                technical_cause=cause_parts[0],
                affected_items=affected_apps_set[:10],
                remediation_steps=remediation_steps[:5],
                technical_details=[],
            )
        )

    issues.sort(key=lambda item: (item.risk_score, SEVERITY_RANK[item.severity]), reverse=True)
    overall = _compute_overall_assessment(issues, highest_severity)

    return AIDiagnosticReport(
        executive_summary=" ".join(summary_parts)[:1200],
        business_impact=" ".join(impact_parts)[:1000],
        root_cause=" ".join(cause_parts)[:1500],
        severity_assessment=highest_severity,
        affected_apps=affected_apps_set[:15],
        remediation_steps=remediation_steps[:10],
        script_tag_2027_action_plan=migration_plan[:15],
        overall_assessment=overall,
        issues=issues,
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
            if not sanitized_payload.get("issues") or not sanitized_payload.get(
                "overall_assessment"
            ):
                deterministic_base = build_deterministic_diagnostic(
                    audit,
                    combined_incidents,
                    security_diff=security_diff,
                    visual_diffs=visual_diffs,
                )
                if not sanitized_payload.get("issues"):
                    sanitized_payload["issues"] = [
                        item.model_dump() for item in deterministic_base.issues
                    ]
                if not sanitized_payload.get("overall_assessment"):
                    sanitized_payload["overall_assessment"] = (
                        deterministic_base.overall_assessment.model_dump()
                        if deterministic_base.overall_assessment is not None
                        else None
                    )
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

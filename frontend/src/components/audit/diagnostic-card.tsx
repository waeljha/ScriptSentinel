"use client";

import React, { useMemo, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Gauge,
  Layers,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type {
  AIDiagnosisPayload,
  DeprecatedScriptTagAppItem,
  DiagnosticIssueItem,
  DiagnosticOverallAssessment,
  IncidentSeverity,
  PublicAuditReport,
} from "@/lib/types";
import { sanitizeAffectedApps, severityLabel } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

const SEVERITY_ORDER: Record<IncidentSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function humanizeFailureReasonFr(reason: string | null | undefined): string {
  const raw = (reason ?? "").trim();
  const upper = raw.toUpperCase();
  if (upper.includes("ERR_BLOCKED_BY_ORB")) {
    return "bloqué par la sécurité du navigateur (ERR_BLOCKED_BY_ORB)";
  }
  if (upper.includes("ERR_BLOCKED_BY_CLIENT")) {
    return "bloqué par un filtre navigateur (ERR_BLOCKED_BY_CLIENT)";
  }
  if (upper.includes("ERR_NAME_NOT_RESOLVED")) {
    return "domaine introuvable (service arrêté ou supprimé)";
  }
  if (upper.includes("TIMED_OUT") || upper.includes("TIMEOUT")) {
    return "serveur trop lent ou inaccessible (délai dépassé)";
  }
  if (upper.includes("404") || upper.includes("410")) {
    return `fichier introuvable (${raw}) — application probablement désinstallée`;
  }
  if (upper.includes("403")) {
    return "accès refusé par le serveur tiers (HTTP 403)";
  }
  if (!raw || raw.toLowerCase() === "network request failed") {
    return "échec de chargement réseau";
  }
  return raw;
}

function deviceLabelFr(device: string | null | undefined): string {
  const low = (device ?? "").trim().toLowerCase();
  if (low === "desktop") return "ordinateur";
  if (low === "mobile") return "mobile";
  return low || "mobile";
}

function looksLegacyEnglishSummary(text: string): boolean {
  const lower = text.toLowerCase();
  return (
    lower.includes("broken third-party script") ||
    lower.includes("use legacy shopify script tags") ||
    lower.includes("deprecated on march 1, 2027") ||
    lower.includes("uncaught javascript runtime error") ||
    lower.includes("multiple jquery library instances") ||
    lower.includes("visual layout regression detected")
  );
}

function deriveIssuesFromReport(
  report: PublicAuditReport,
  diagnosis: AIDiagnosisPayload,
  deprecatedApps: DeprecatedScriptTagAppItem[]
): DiagnosticIssueItem[] {
  const issues: DiagnosticIssueItem[] = [];

  if (report.checkout_hijack_detected) {
    const target = report.hijack_target_host || "un domaine externe non autorisé";
    issues.push({
      id: "checkout_hijacking",
      title: "Redirection suspecte hors du paiement Shopify",
      severity: "critical",
      risk_score: 10,
      urgency: "Immédiate (aujourd'hui)",
      impact_area: "Sécurité & paiements",
      effort: "30 min à 1 h",
      simple_summary: `Au clic sur le paiement, le visiteur est renvoyé vers ${target} au lieu du paiement officiel Shopify.`,
      business_impact:
        "Critique : risque direct de détournement de paiement, de fraude et de perte de confiance client.",
      technical_cause:
        diagnosis.root_cause ||
        `Redirection principale interceptée hors liste blanche Shopify vers ${target}.`,
      affected_items: report.hijack_target_host ? [report.hijack_target_host] : [],
      remediation_steps:
        diagnosis.remediation_steps.length > 0
          ? diagnosis.remediation_steps
          : [
              `Vérifier immédiatement theme.liquid, cart.liquid et les apps récentes pour supprimer toute référence à ${target}.`,
              "Révoquer les accès suspects dans Shopify Admin > Paramètres > Utilisateurs.",
            ],
      technical_details: report.hijack_target_host
        ? [`Domaine externe détecté : ${report.hijack_target_host}`]
        : [],
    });
  }

  if (report.broken_scripts_count > 0) {
    const brokenInc = report.incidents.find(
      (inc) => inc.incident_type === "broken_third_party_script"
    );
    const evidenceScripts = Array.isArray(brokenInc?.evidence?.scripts)
      ? (brokenInc.evidence.scripts as Array<{
          url?: string;
          hostname?: string;
          status_code?: number | null;
          failure_reason?: string | null;
          device?: string | null;
          app_name?: string | null;
        }>)
      : [];

    const sourceList =
      evidenceScripts.length > 0
        ? evidenceScripts
        : report.broken_scripts.map((s) => ({
            url: s.url,
            hostname: s.hostname,
            status_code: s.status_code,
            failure_reason: s.status_code ? `HTTP ${s.status_code}` : null,
            device: s.viewport,
            app_name: s.app_name,
          }));

    const items = sanitizeAffectedApps(
      sourceList.map((s) => s.app_name || s.hostname || "")
    );
    const details = sourceList.slice(0, 8).map((s) => {
      const host = s.hostname || s.url || "script externe";
      const reason = humanizeFailureReasonFr(
        s.failure_reason || (s.status_code ? `HTTP ${s.status_code}` : null)
      );
      return `${host} (${deviceLabelFr(s.device)}) — ${reason}`;
    });
    const count = Math.max(report.broken_scripts_count, sourceList.length);
    const shortList = items.slice(0, 3).join(", ") || "des domaines externes";

    issues.push({
      id: "broken_scripts",
      title:
        count > 1
          ? `${count} scripts externes en erreur`
          : "1 script externe en erreur",
      severity: "medium",
      risk_score: 6,
      urgency: "Sous 7 à 14 jours",
      impact_area: "Vitesse & stabilité",
      effort: "15 à 30 min",
      simple_summary: `Votre boutique tente de charger ${count} fichier(s) externe(s) (${shortList}) qui échouent ou sont bloqués par le navigateur.`,
      business_impact:
        "Modéré : ralentit l'ouverture des pages sur mobile et peut casser un widget.",
      technical_cause:
        "Une application désinstallée a probablement laissé un morceau de code <script> dans le thème.",
      affected_items: items,
      remediation_steps: [
        "Ouvrir Shopify Admin > Boutique en ligne > Thèmes > Modifier le code, puis vérifier layout/theme.liquid.",
        "Supprimer les balises <script> d'applications désinstallées ou réparer l'intégration.",
        "Relancer un audit pour vérifier que plus aucun script ne reste en erreur.",
      ],
      technical_details: details,
    });
  }

  if (deprecatedApps.length > 0) {
    const count = deprecatedApps.length;
    const totalFiles = deprecatedApps.reduce((acc, a) => acc + a.scripts_count, 0);
    const appNames = sanitizeAffectedApps(
      deprecatedApps.map((a) => a.app_name || a.root_domain)
    );
    issues.push({
      id: "script_tags_2027",
      title:
        count > 1
          ? `${count} applications à migrer avant le 1er mars 2027`
          : "1 application à migrer avant le 1er mars 2027",
      severity: "high",
      risk_score: 6,
      urgency: "À planifier (avant mars 2027)",
      impact_area: "Conformité Shopify 2027",
      effort: "30 min à 2 h",
      simple_summary: `${count} application(s) (${totalFiles} fichiers JS) utilisent l'ancienne méthode Shopify désactivée le 1er mars 2027.`,
      business_impact:
        "Après le 1er mars 2027, ces outils (chat, avis, tracking) s'arrêteront net sans migration.",
      technical_cause:
        "Scripts injectés via l'ancienne API Shopify ScriptTag (?shop=...myshopify.com).",
      affected_items: appNames,
      remediation_steps: [
        "Ouvrir Shopify Admin > Boutique en ligne > Thèmes > Personnaliser > App embeds.",
        "Activer la version Theme App Extension ou Web Pixel puis retirer l'ancien script.",
      ],
      technical_details: deprecatedApps
        .slice(0, 10)
        .map(
          (app) =>
            `${app.app_name || app.root_domain} — ${app.scripts_count} fichier(s) JS`
        ),
    });
  }

  if (report.js_errors_count > 0) {
    issues.push({
      id: "js_errors",
      title: `${report.js_errors_count} erreur(s) JavaScript pendant la navigation`,
      severity: "medium",
      risk_score: 5,
      urgency: "Sous 14 jours",
      impact_area: "Expérience d'achat",
      effort: "30 min",
      simple_summary: `${report.js_errors_count} erreur(s) JavaScript détectée(s) pendant le test.`,
      business_impact:
        "Certains boutons ou pixels publicitaires peuvent ne pas fonctionner correctement.",
      technical_cause:
        "Exception JavaScript non gérée détectée pendant le parcours acheteur.",
      affected_items: [],
      remediation_steps: [
        "Ouvrir la console navigateur (F12 > Console) sur la page produit et le panier.",
      ],
      technical_details: (report.report_payload?.js_errors ?? [])
        .slice(0, 5)
        .map((e) => `[${deviceLabelFr(e.viewport)} • ${e.step}] ${e.message}`),
    });
  }

  if (issues.length === 0) {
    issues.push({
      id: "general_diagnostic",
      title: "Anomalie détectée sur la boutique",
      severity: diagnosis.severity_assessment,
      risk_score:
        diagnosis.severity_assessment === "critical"
          ? 9
          : diagnosis.severity_assessment === "high"
            ? 7
            : diagnosis.severity_assessment === "medium"
              ? 5
              : 3,
      urgency:
        diagnosis.severity_assessment === "critical"
          ? "Immédiate"
          : "Sous 7 jours",
      impact_area: "Stabilité boutique",
      effort: "15 à 30 min",
      simple_summary: diagnosis.executive_summary,
      business_impact: diagnosis.business_impact,
      technical_cause: diagnosis.root_cause,
      affected_items: sanitizeAffectedApps(diagnosis.affected_apps),
      remediation_steps: diagnosis.remediation_steps,
      technical_details: [],
    });
  }

  return issues.sort(
    (a, b) =>
      b.risk_score - a.risk_score ||
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
  );
}

function computeOverallAssessment(
  issues: DiagnosticIssueItem[],
  severity: IncidentSeverity
): DiagnosticOverallAssessment {
  const maxScore = issues.reduce((m, i) => Math.max(m, i.risk_score), 4);
  if (severity === "critical" || maxScore >= 9) {
    return {
      verdict: "Action immédiate requise",
      risk_score: maxScore,
      urgency: "Immédiate (aujourd'hui)",
      sales_impact: "Élevé — risque direct sur les paiements ou les commandes",
      issue_count: issues.length,
    };
  }
  if (severity === "high" || maxScore >= 7) {
    return {
      verdict: "À corriger rapidement",
      risk_score: maxScore,
      urgency: "Sous 7 jours",
      sales_impact: "Modéré à élevé — sécurité ou continuité Shopify à sécuriser",
      issue_count: issues.length,
    };
  }
  return {
    verdict: "Points d'attention à planifier",
    risk_score: maxScore,
    urgency: "Sous 30 jours",
    sales_impact: "Modéré — ralentissements, erreurs ou conformité 2027",
    issue_count: issues.length,
  };
}

function riskBarColor(score: number): string {
  if (score >= 9) return "bg-[#fb8294]";
  if (score >= 7) return "bg-[#f3c575]";
  if (score >= 5) return "bg-[#70d8ec]";
  return "bg-[#83f0bd]";
}

function riskTextColor(score: number): string {
  if (score >= 9) return "text-[#fb8294]";
  if (score >= 7) return "text-[#f3c575]";
  if (score >= 5) return "text-[#70d8ec]";
  return "text-[#83f0bd]";
}

export function DiagnosticCard({
  report,
  diagnosis,
  deprecatedApps,
  filteredAffectedApps,
}: {
  report: PublicAuditReport;
  diagnosis: AIDiagnosisPayload;
  deprecatedApps: DeprecatedScriptTagAppItem[];
  filteredAffectedApps: string[];
}): React.ReactElement {
  const issues = useMemo<DiagnosticIssueItem[]>(() => {
    if (diagnosis.issues && diagnosis.issues.length > 0) {
      return diagnosis.issues;
    }
    return deriveIssuesFromReport(report, diagnosis, deprecatedApps);
  }, [report, diagnosis, deprecatedApps]);

  const overall = useMemo<DiagnosticOverallAssessment>(() => {
    if (diagnosis.overall_assessment) {
      return diagnosis.overall_assessment;
    }
    return computeOverallAssessment(issues, diagnosis.severity_assessment);
  }, [diagnosis, issues]);

  const displaySummary = useMemo(() => {
    if (
      (!diagnosis.issues || diagnosis.issues.length === 0) &&
      looksLegacyEnglishSummary(diagnosis.executive_summary)
    ) {
      return issues.map((i) => i.simple_summary).join(" ");
    }
    return diagnosis.executive_summary;
  }, [diagnosis, issues]);

  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const allExpanded =
    issues.length > 0 && issues.every((issue) => Boolean(expandedIds[issue.id]));

  function toggleIssue(id: string): void {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  function toggleAll(): void {
    if (allExpanded) {
      setExpandedIds({});
    } else {
      const next: Record<string, boolean> = {};
      for (const issue of issues) next[issue.id] = true;
      setExpandedIds(next);
    }
  }

  const sev = severityLabel(diagnosis.severity_assessment);

  return (
    <article className="ss-alert-panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <span className="grid h-8 w-8 place-items-center rounded-[11px] border border-[#f68ba0]/20 bg-[#c64861]/12 text-[#f191a5]">
            <ShieldAlert className="h-4 w-4" />
          </span>
          <div>
            <h2 className="font-display text-sm font-semibold text-[#f0edf8]">
              Diagnostic prioritaire
            </h2>
            <span className="text-[10px] text-[#8791a9]">
              {diagnosis.used_fallback ? "Analyse Shopify" : diagnosis.provider}
            </span>
          </div>
        </div>
        <Badge tone={sev.tone}>{sev.label}</Badge>
      </div>

      <p className="mt-3.5 text-xs leading-relaxed text-[#a5acc0]">
        {displaySummary}
      </p>

      {/* Global Evaluation Strip */}
      <div className="mt-4 grid gap-3 rounded-[14px] border border-[#bde2d8]/12 bg-[#071111]/70 p-3.5 sm:grid-cols-3">
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-[#859992]">
            <Gauge className="h-3.5 w-3.5 text-[#83f0bd]" />
            Évaluation
          </div>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-xs font-semibold text-[#f0edf8]">
              {overall.verdict}
            </span>
            <span
              className={`font-mono text-xs font-bold ${riskTextColor(overall.risk_score)}`}
            >
              {overall.risk_score}/10
            </span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.08]">
            <div
              className={`h-full rounded-full ${riskBarColor(overall.risk_score)}`}
              style={{ width: `${Math.min(100, overall.risk_score * 10)}%` }}
            />
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-[#8791a9]">
            <Clock className="h-3.5 w-3.5 text-[#83dff0]" />
            Urgence
          </div>
          <div className="text-xs font-semibold text-[#f0edf8]">
            {overall.urgency}
          </div>
          <div className="text-[10px] text-[#7e899f]">
            {overall.issue_count} point(s) à traiter
          </div>
        </div>

        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-[#8791a9]">
            <AlertCircle className="h-3.5 w-3.5 text-[#f3c575]" />
            Impact ventes
          </div>
          <div className="text-[11px] leading-relaxed text-[#c6cade]">
            {overall.sales_impact}
          </div>
        </div>
      </div>

      {/* Expandable Per-Issue Diagnostics */}
      <div className="mt-4 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-[10px] font-bold uppercase tracking-wider text-[#8791a9]">
            Problèmes détectés ({issues.length})
          </h3>
          {issues.length > 1 ? (
            <button
              type="button"
              onClick={toggleAll}
              className="text-[11px] font-semibold text-[#83f0bd] hover:text-white"
            >
              {allExpanded ? "Tout replier" : "Tout déplier"}
            </button>
          ) : null}
        </div>

        {issues.map((issue) => {
          const issueSev = severityLabel(issue.severity);
          const isExpanded = Boolean(expandedIds[issue.id]);
          const issueItems = sanitizeAffectedApps(issue.affected_items);

          return (
            <div
              key={issue.id}
              data-testid={`diagnostic-issue-${issue.id}`}
              className="rounded-[14px] border border-[#bde2d8]/12 bg-[#091314]/75 p-3.5"
            >
              <div className="flex flex-col justify-between gap-2.5 sm:flex-row sm:items-start">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={issueSev.tone}>{issueSev.label}</Badge>
                    <span
                      className={`rounded-[8px] border border-white/10 bg-white/[0.04] px-2 py-0.5 font-mono text-[10px] font-bold ${riskTextColor(issue.risk_score)}`}
                    >
                      Risque {issue.risk_score}/10
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-[8px] border border-white/10 bg-white/[0.03] px-2 py-0.5 text-[10px] text-[#a5acc0]">
                      <Layers className="h-3 w-3 text-[#7e899f]" />
                      {issue.impact_area}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-[#f2f4fb]">
                    {issue.title}
                  </div>
                  <p className="text-[11px] leading-relaxed text-[#a5acc0]">
                    {issue.simple_summary}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => toggleIssue(issue.id)}
                  aria-expanded={isExpanded}
                  aria-controls={`diagnostic-detail-${issue.id}`}
                  className="inline-flex h-8 shrink-0 items-center justify-center gap-1 rounded-[10px] border border-[#83f0bd]/30 bg-[#45d6a0]/12 px-3 text-[11px] font-semibold text-[#d5ffea] transition-colors hover:bg-[#45d6a0]/25"
                >
                  <span>{isExpanded ? "Masquer les détails" : "Détails"}</span>
                  {isExpanded ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>

              {isExpanded ? (
                <div
                  id={`diagnostic-detail-${issue.id}`}
                  className="mt-3.5 grid gap-3 border-t border-[var(--line)] pt-3.5 md:grid-cols-2"
                >
                  <div className="space-y-2.5">
                    <div className="rounded-[11px] border border-[var(--line)] bg-white/[0.025] p-3">
                      <div className="mb-1 flex items-center justify-between text-[10px] font-bold uppercase text-[#c6cade]">
                        <span>Impact concret</span>
                        <span className="inline-flex items-center gap-1 font-normal normal-case text-[#7e899f]">
                          <Wrench className="h-3 w-3" />
                          {issue.effort}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-[#a5acc0]">
                        {issue.business_impact}
                      </p>
                    </div>

                    <div className="rounded-[11px] border border-[var(--line)] bg-white/[0.025] p-3">
                      <div className="mb-1 text-[10px] font-bold uppercase text-[#c6cade]">
                        Cause technique
                      </div>
                      <p className="text-[11px] leading-relaxed text-[#8791a9]">
                        {issue.technical_cause}
                      </p>
                    </div>

                    {issueItems.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {issueItems.map((item) => (
                          <Badge key={item} tone="neutral">
                            {item}
                          </Badge>
                        ))}
                      </div>
                    ) : null}
                  </div>

                  <div className="space-y-2.5">
                    <div className="rounded-[11px] border border-[#56d6a8]/20 bg-[#2fa67e]/8 p-3">
                      <div className="mb-1.5 flex items-center gap-1.5 text-[10px] font-bold uppercase text-[#6de0b5]">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Comment corriger
                      </div>
                      <ol className="list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-[#d3d8e7]">
                        {issue.remediation_steps.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>

                    {issue.technical_details.length > 0 ? (
                      <div className="rounded-[11px] border border-[var(--line)] bg-[#060913]/90 p-3">
                        <div className="mb-1 text-[10px] font-bold uppercase text-[#7e899f]">
                          Détails techniques
                        </div>
                        <ul className="space-y-1 font-mono text-[10px] text-[#b9c3d8]">
                          {issue.technical_details.map((line, idx) => (
                            <li key={idx} className="break-words">
                              • {line}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>

      {/* Affected Domains Chips */}
      {filteredAffectedApps.length > 0 ? (
        <div className="mt-4 border-t border-[#beade3]/10 pt-3">
          <div className="text-[10px] font-semibold text-[#7e899f]">
            Domaines &amp; applications concernés :
          </div>
          <ul
            role="list"
            aria-label="Domaines et applications concernés"
            className="mt-2 flex flex-wrap gap-1.5"
          >
            {filteredAffectedApps.map((app, idx) => (
              <li key={app} className="inline-flex items-center">
                <span className="rounded-[8px] border border-[#9faacb]/15 bg-white/[0.04] px-2 py-1 text-[10px] text-[#a1aabe]">
                  {app}
                </span>
                {idx < filteredAffectedApps.length - 1 ? (
                  <span className="sr-only">, </span>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </article>
  );
}

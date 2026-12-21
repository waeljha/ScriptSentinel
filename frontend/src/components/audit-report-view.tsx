"use client";

import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  ArrowRight,
  Check,
  Clock,
  Code2,
  ExternalLink,
  Globe,
  LayoutGrid,
  Lock,
  Play,
  Route,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { AiReadinessCard } from "@/components/audit/ai-readiness-card";
import { DiagnosticCard } from "@/components/audit/diagnostic-card";
import { JourneyReplayPanel } from "@/components/audit/journey-replay-panel";
import { LiveProgressStepper } from "@/components/audit/live-progress-stepper";
import { OverviewHealthPanel } from "@/components/audit/overview-health-panel";
import { computeHealthScore } from "@/components/audit/report-helpers";
import { ScriptsInventoryPanel } from "@/components/audit/scripts-inventory-panel";
import { PdfDownloadButton } from "@/components/pdf/pdf-download-button";
import {
  type AuditViewTab,
  useWorkspace,
} from "@/components/shell/workspace-context";
import { Badge } from "@/components/ui/badge";
import { recordRecentAudit } from "@/lib/recent-audits";
import type { PublicAuditReport } from "@/lib/types";
import {
  formatDateTime,
  formatDuration,
  isNativeShopifyDomain,
  resolveDeprecatedScriptTagApps,
  sanitizeAffectedApps,
  statusLabel,
} from "@/lib/utils";

const TABS: Array<{ key: AuditViewTab; label: string }> = [
  { key: "overview", label: "Vue globale" },
  { key: "scripts", label: "Scripts" },
  { key: "readiness", label: "AI readiness" },
  { key: "journey", label: "Parcours" },
  { key: "actions", label: "Remédiation" },
];

export function AuditReportView({
  token,
  initialReport = null,
}: {
  token: string;
  initialReport?: PublicAuditReport | null;
}): React.ReactElement {
  const [report, setReport] = useState<PublicAuditReport | null>(initialReport);
  const [error, setError] = useState<string | null>(null);
  const [activeViewport, setActiveViewport] = useState<"mobile" | "desktop">(
    "mobile"
  );
  const [copied, setCopied] = useState(false);

  const {
    activeTab,
    setActiveTab,
    setActiveAudit,
    openNewAuditModal,
    pushToast,
    searchQuery,
  } = useWorkspace();

  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [lensStyle, setLensStyle] = useState<{ width: number; left: number }>({
    width: 0,
    left: 0,
  });

  useLayoutEffect(() => {
    const activeEl = tabRefs.current[activeTab];
    if (activeEl) {
      setLensStyle({
        width: activeEl.offsetWidth,
        left: activeEl.offsetLeft - 4,
      });
    }
  }, [activeTab, report?.run_id]);

  // Register active audit in workspace context & local recent history
  useEffect(() => {
    if (!report) return;
    const { apps } = resolveDeprecatedScriptTagApps(report);
    const depCount =
      apps.length > 0 ? apps.length : report.deprecated_script_tags_count;
    const score = computeHealthScore(report, depCount);
    const alertCount = report.broken_scripts_count + report.incidents_count;

    setActiveAudit({
      token: report.public_token,
      domain: report.store_domain,
      alertCount,
      scriptsCount: report.scripts.length,
    });

    if (report.status !== "pending" && report.status !== "running") {
      recordRecentAudit({
        token: report.public_token,
        domain: report.store_domain,
        storeUrl: report.store_url,
        status: report.status,
        score,
        updatedAt: report.started_at,
      });
    }

    return () => {
      setActiveAudit(null);
    };
  }, [report, setActiveAudit]);

  async function handleShare(): Promise<void> {
    if (typeof window === "undefined") return;
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      pushToast("Lien du rapport copié dans le presse-papiers.");
      setTimeout(() => setCopied(false), 2200);
    } catch {
      pushToast("Lien prêt à être partagé depuis la barre d'adresse.");
    }
  }

  if (error) {
    return (
      <div className="mx-auto max-w-3xl py-12">
        <div className="ss-alert-panel border-[#fb8294]/35 p-6">
          <div className="flex items-center gap-2 font-display text-lg font-bold text-[#ffd5dc]">
            <ShieldAlert className="h-5 w-5 text-[#fb8294]" />
            Rapport introuvable
          </div>
          <p className="mt-2 text-xs text-[#f8b2be]">{error}</p>
        </div>
      </div>
    );
  }

  if (!report || report.status === "pending" || report.status === "running") {
    return (
      <LiveProgressStepper
        token={token}
        report={report}
        shouldPoll={
          !report || report.status === "pending" || report.status === "running"
        }
        onReport={setReport}
        onError={setError}
      />
    );
  }

  const st = statusLabel(report.status);
  const thirdPartyScripts = report.scripts.filter(
    (s) => s.is_third_party && !isNativeShopifyDomain(s.hostname || s.url)
  );
  const { apps: deprecatedApps, totalFiles: totalDeprecatedFiles } =
    resolveDeprecatedScriptTagApps(report);
  const deprecatedAppsCount =
    deprecatedApps.length > 0
      ? deprecatedApps.length
      : report.deprecated_script_tags_count;
  const filteredAffectedApps = sanitizeAffectedApps(
    report.ai_diagnosis?.affected_apps
  );
  const visibleIncidents = report.incidents.filter((inc) => {
    if (
      inc.incident_type === "broken_third_party_script" &&
      report.broken_scripts_count === 0
    ) {
      return false;
    }
    if (
      inc.incident_type === "script_tag_2027_deprecated" &&
      deprecatedAppsCount === 0
    ) {
      return false;
    }
    return true;
  });

  const healthScore = computeHealthScore(report, deprecatedAppsCount);
  const readiness =
    report.ai_readiness ?? report.partial_results?.ai_readiness ?? null;

  return (
    <div className="space-y-5">
      {/* Eyebrow & Heading */}
      <section>
        <div className="flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.9px] text-[#8b95ad]">
          <span className="h-1.5 w-1.5 rounded-full bg-[#57d6a8] shadow-[0_0_9px_rgba(87,214,168,0.8)]" />
          Audit e-commerce <span className="text-[#58637a]">/</span> Rapport
          détaillé
        </div>

        <div className="mt-3 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <h1 className="font-display text-3xl font-bold tracking-[-0.04em] text-[#f3f4fa] sm:text-[36px]">
              {report.store_domain}
            </h1>
            <p className="mt-1.5 text-xs text-[#9bb0a7]">
              Vue complète de la santé technique, de la sécurité checkout et du
              parcours acheteur.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="inline-flex items-center gap-1.5 text-xs text-[#9bb0a7]">
              <Clock className="h-3.5 w-3.5 text-[#9bb0a7]" />
              <span>{formatDateTime(report.started_at)}</span>
            </div>
            <button
              type="button"
              onClick={() => openNewAuditModal(report.store_url)}
              className="ss-glass ss-btn-primary inline-flex h-10 items-center gap-2 rounded-[13px] px-4 text-xs font-bold"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Lancer un audit</span>
            </button>
          </div>
        </div>

        {/* Status Meta Line */}
        <div className="mt-4 flex flex-wrap items-center gap-2.5 text-[11px]">
          <Badge tone={st.tone}>
            <Check className="h-3 w-3" />
            {st.label}
          </Badge>
          {report.checkout_hijack_detected ? (
            <Badge tone="danger">ALERTE CHECKOUT HIJACKING</Badge>
          ) : null}
          {report.consensus_retested ? (
            <Badge tone="info">
              Consensus double-contexte{" "}
              {report.consensus_confirmed ? "confirmé" : "filtré"}
            </Badge>
          ) : null}
          <span className="text-[#9bb0a7]">
            Audit #SS-{report.run_id.slice(0, 6).toUpperCase()}
          </span>
          <span className="h-1 w-1 rounded-full bg-[#4c5870]" />
          <span className="text-[#9bb0a7]">
            Durée : {formatDuration(report.duration_ms)}
          </span>
          <span className="h-1 w-1 rounded-full bg-[#4c5870]" />
          <a
            href={report.store_url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-[#b5d6c5] hover:text-white"
          >
            Ouvrir le site <ArrowRight className="h-3 w-3" />
          </a>
          {report.product_used_url ? (
            <a
              href={report.product_used_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[#83f0bd] hover:text-white"
            >
              Produit testé <ExternalLink className="h-3 w-3" />
            </a>
          ) : null}
        </div>
      </section>

      {/* Error / Clean Isolation Banners */}
      {report.status === "error" ? (
        <div className="ss-alert-panel border-[#fb8294]/35 p-5">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <div className="flex items-center gap-2 font-display text-sm font-bold text-[#ffd5dc]">
                <ShieldAlert className="h-4 w-4 text-[#fb8294]" />
                Audit interrompu (Erreur technique)
              </div>
              <p className="mt-1 text-xs text-[#f8b2be]">
                {report.error_message ||
                  "L'exécution synthétique a été interrompue avant la fin du parcours."}
              </p>
            </div>
            <button
              type="button"
              onClick={() => openNewAuditModal(report.store_url)}
              className="ss-glass inline-flex h-9 shrink-0 items-center rounded-[11px] px-4 text-xs font-semibold text-[#ffd5dc]"
            >
              Relancer un audit
            </button>
          </div>
        </div>
      ) : null}

      {report.status === "password_protected" ||
      report.status === "bot_challenge" ? (
        <div className="ss-panel border-[#f3c575]/30 bg-[#a97a2a]/10 p-5">
          <div className="flex items-center gap-2 font-display text-sm font-bold text-[#f3c575]">
            <Lock className="h-4 w-4" />
            {report.status === "password_protected"
              ? "Boutique protégée par mot de passe (/password)"
              : "Protection Anti-Bot Cloudflare détectée"}
          </div>
          <p className="mt-1 text-xs text-[#e9d5b0]">
            Conformément à la politique anti-faux-positif de ScriptSentinel, cet
            état est isolé proprement sans déclencher de fausse alerte de panne
            ni consommer de crédit IA.
          </p>
        </div>
      ) : null}

      {/* 4 Liquid Glass KPI Cards */}
      <section
        aria-label="Indicateurs clés"
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        <article className="ss-panel min-h-[120px] p-4 transition-transform hover:-translate-y-0.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.6px] text-[#929bb0]">
              Score de santé
            </span>
            <span className="grid h-7 w-7 place-items-center rounded-[10px] border border-[#83f0bd]/18 bg-[#49d69b]/12 text-[#83f0bd]">
              <Sparkles className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-1.5">
            <span className="font-display text-3xl font-bold tracking-tight text-[#f1f3fa] tabular-nums">
              {healthScore}
            </span>
            <span className="text-xs text-[#778198]">/ 100</span>
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[10px] text-[#79839b]">
            <span
              className={
                report.checkout_hijack_detected
                  ? "font-bold text-[#fb8294]"
                  : "font-bold text-[#5ed3ab]"
              }
            >
              {report.checkout_hijack_detected
                ? "Détournement détecté"
                : "Whitelist Shopify OK"}
            </span>
          </div>
        </article>

        <article className="ss-panel min-h-[120px] p-4 transition-transform hover:-translate-y-0.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.6px] text-[#929bb0]">
              Script Tags 2027
            </span>
            <span className="grid h-7 w-7 place-items-center rounded-[10px] border border-[#64dcca]/18 bg-[#31baa4]/10 text-[#64dcca]">
              <Code2 className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-display text-3xl font-bold tracking-tight text-[#f1f3fa] tabular-nums">
              {deprecatedAppsCount}
            </span>
            <span className="text-xs text-[#778198]">
              {deprecatedAppsCount > 0 ? "à migrer" : "prêt 2027"}
            </span>
          </div>
          <div className="mt-2 text-[10px] text-[#79839b]">
            {thirdPartyScripts.length} script(s) tiers •{" "}
            <span className="font-semibold text-[#e8bb73]">
              {totalDeprecatedFiles} fichier(s) 2027
            </span>
          </div>
        </article>

        <article className="ss-panel min-h-[120px] p-4 transition-transform hover:-translate-y-0.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.6px] text-[#929bb0]">
              Cassés / Erreurs JS
            </span>
            <span className="grid h-7 w-7 place-items-center rounded-[10px] border border-[#f48da0]/18 bg-[#c2425c]/10 text-[#f48da0]">
              <ShieldCheck className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-1.5">
            <span className="font-display text-3xl font-bold tracking-tight text-[#f1f3fa] tabular-nums">
              {report.broken_scripts_count} / {report.js_errors_count}
            </span>
          </div>
          <div className="mt-2 text-[10px] text-[#79839b]">
            {report.duplicate_jquery_detected ? (
              <span className="font-semibold text-[#e8bb73]">
                Doublon jQuery détecté
              </span>
            ) : (
              <span className="font-semibold text-[#5ed3ab]">jQuery propre</span>
            )}
          </div>
        </article>

        <article className="ss-panel min-h-[120px] p-4 transition-transform hover:-translate-y-0.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-[0.6px] text-[#929bb0]">
              SSIM &amp; TTFB Mobile
            </span>
            <span className="grid h-7 w-7 place-items-center rounded-[10px] border border-[#e9bd73]/18 bg-[#c29136]/10 text-[#e9bd73]">
              <Clock className="h-3.5 w-3.5" />
            </span>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-display text-3xl font-bold tracking-tight text-[#f1f3fa] tabular-nums">
              {report.mobile_ssim_score !== null
                ? `${(report.mobile_ssim_score * 100).toFixed(1)}%`
                : readiness?.mobile_ttfb_ms !== null &&
                    readiness?.mobile_ttfb_ms !== undefined
                  ? `${readiness.mobile_ttfb_ms} ms`
                  : "Baseline"}
            </span>
          </div>
          <div className="mt-2 text-[10px] text-[#79839b]">
            <span
              className={
                report.visual_anomaly_detected
                  ? "font-bold text-[#fb8294]"
                  : "font-bold text-[#5ed3ab]"
              }
            >
              {report.visual_anomaly_detected ? "Régression SSIM" : "Stable"}
            </span>
            {readiness?.mobile_ttfb_ms !== null &&
            readiness?.mobile_ttfb_ms !== undefined
              ? ` • TTFB ${readiness.mobile_ttfb_ms} ms`
              : ""}
          </div>
        </article>
      </section>

      {/* Sliding Liquid Glass Tabs + Share / PDF Export */}
      <div className="ss-no-print flex flex-wrap items-center justify-between gap-3">
        <div
          className="ss-glass relative flex w-fit max-w-full items-center gap-1 overflow-x-auto rounded-[16px] p-1"
          role="tablist"
          aria-label="Sections du rapport"
        >
          {lensStyle.width > 0 ? (
            <span
              aria-hidden="true"
              className="ss-tab-lens"
              style={{
                width: `${lensStyle.width}px`,
                transform: `translateX(${lensStyle.left}px)`,
              }}
            />
          ) : null}
          {TABS.map((t, index) => {
            const isActive = activeTab === t.key;
            return (
              <button
                key={t.key}
                ref={(el) => {
                  tabRefs.current[t.key] = el;
                }}
                type="button"
                role="tab"
                aria-selected={isActive}
                tabIndex={isActive ? 0 : -1}
                onClick={() => setActiveTab(t.key)}
                onKeyDown={(e) => {
                  let nextIndex: number | null = null;
                  if (e.key === "ArrowRight") {
                    nextIndex = (index + 1) % TABS.length;
                  } else if (e.key === "ArrowLeft") {
                    nextIndex = (index - 1 + TABS.length) % TABS.length;
                  } else if (e.key === "Home") {
                    nextIndex = 0;
                  } else if (e.key === "End") {
                    nextIndex = TABS.length - 1;
                  }
                  if (nextIndex !== null) {
                    e.preventDefault();
                    const nextKey = TABS[nextIndex].key;
                    setActiveTab(nextKey);
                    tabRefs.current[nextKey]?.focus();
                  }
                }}
                className={`relative z-10 flex min-h-[34px] items-center gap-1.5 whitespace-nowrap rounded-[11px] px-3 text-xs font-semibold transition-colors ${
                  isActive ? "text-[#e5fff1]" : "text-[#9bb0a7] hover:text-white"
                }`}
              >
                {t.key === "overview" ? (
                  <LayoutGrid className="h-3.5 w-3.5" />
                ) : t.key === "scripts" ? (
                  <Code2 className="h-3.5 w-3.5" />
                ) : t.key === "readiness" ? (
                  <Globe className="h-3.5 w-3.5" />
                ) : t.key === "journey" ? (
                  <Route className="h-3.5 w-3.5" />
                ) : (
                  <Sparkles className="h-3.5 w-3.5" />
                )}
                <span>{t.label}</span>
                {t.key === "scripts" && report.broken_scripts_count > 0 ? (
                  <span className="rounded-[7px] border border-[#f58294]/25 bg-[#e24b69]/15 px-1.5 py-0.5 text-[9px] text-[#f18a9d]">
                    {report.broken_scripts_count}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleShare}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-[11px] border border-[var(--line)] bg-white/[0.025] px-3 text-xs font-semibold text-[#c9cfe0] hover:border-[var(--line-hi)] hover:text-white"
          >
            <Share2 className="h-3.5 w-3.5" />
            <span>{copied ? "Lien copié !" : "Partager"}</span>
          </button>
          <PdfDownloadButton
            report={report}
            variant="primary"
            label="Exporter PDF (Mars 2027)"
          />
        </div>
      </div>

      {/* Tab Panes */}
      {activeTab === "overview" ? (
        <div className="ss-pane-enter space-y-4">
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,0.95fr)]">
            <OverviewHealthPanel
              report={report}
              healthScore={healthScore}
              thirdPartyCount={thirdPartyScripts.length}
              deprecatedAppsCount={deprecatedAppsCount}
              activeViewport={activeViewport}
            />
            {report.ai_diagnosis ? (
              <DiagnosticCard
                report={report}
                diagnosis={report.ai_diagnosis}
                deprecatedApps={deprecatedApps}
                filteredAffectedApps={filteredAffectedApps}
              />
            ) : (
              <article className="ss-panel flex flex-col justify-between p-5">
                <div>
                  <div className="flex items-center gap-2 font-display text-sm font-semibold text-[#6de0b5]">
                    <ShieldCheck className="h-4 w-4" />
                    Aucun incident critique détecté
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-[#a5acc0]">
                    Le parcours synthétique mobile et desktop s&apos;est déroulé
                    sans anomalie bloquante. Aucun appel IA payant n&apos;a été
                    consommé sur ce run sain.
                  </p>
                </div>
                <div className="mt-4 flex flex-wrap gap-2">
                  <Badge tone="success">0 Hijacking</Badge>
                  <Badge tone="neutral">0 coût IA</Badge>
                </div>
              </article>
            )}
          </div>

          <JourneyReplayPanel
            report={report}
            activeViewport={activeViewport}
            onChangeViewport={setActiveViewport}
            compact
          />

          <ScriptsInventoryPanel
            report={report}
            thirdPartyScripts={thirdPartyScripts}
            deprecatedApps={deprecatedApps}
            totalDeprecatedFiles={totalDeprecatedFiles}
            visibleIncidents={visibleIncidents}
            searchQuery={searchQuery}
            onOpenActions={() => setActiveTab("actions")}
          />

          {readiness ? <AiReadinessCard result={readiness} /> : null}
        </div>
      ) : null}

      {activeTab === "scripts" ? (
        <div className="ss-pane-enter">
          <ScriptsInventoryPanel
            report={report}
            thirdPartyScripts={thirdPartyScripts}
            deprecatedApps={deprecatedApps}
            totalDeprecatedFiles={totalDeprecatedFiles}
            visibleIncidents={visibleIncidents}
            searchQuery={searchQuery}
            onOpenActions={() => setActiveTab("actions")}
          />
        </div>
      ) : null}

      {activeTab === "readiness" ? (
        <div className="ss-pane-enter">
          {readiness ? (
            <AiReadinessCard result={readiness} />
          ) : (
            <div className="ss-panel p-6 text-xs text-[#8992aa]">
              Aucune télémétrie AI Readiness enregistrée pour cet audit.
            </div>
          )}
        </div>
      ) : null}

      {activeTab === "journey" ? (
        <div className="ss-pane-enter">
          <JourneyReplayPanel
            report={report}
            activeViewport={activeViewport}
            onChangeViewport={setActiveViewport}
          />
        </div>
      ) : null}

      {activeTab === "actions" ? (
        <div className="ss-pane-enter space-y-4">
          {report.ai_diagnosis ? (
            <DiagnosticCard
              report={report}
              diagnosis={report.ai_diagnosis}
              deprecatedApps={deprecatedApps}
              filteredAffectedApps={filteredAffectedApps}
            />
          ) : (
            <div className="ss-panel p-6 text-xs text-[#6de0b5]">
              Aucune remédiation urgente requise — tous les voyants techniques
              sont au vert.
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}

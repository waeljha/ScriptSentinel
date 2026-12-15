"use client";

import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Copy,
  ExternalLink,
  Loader2,
  Lock,
  Monitor,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Video,
} from "lucide-react";
import { getPublicAuditReport } from "@/lib/api";
import type { PublicAuditReport, ViewportTelemetry } from "@/lib/types";
import {
  formatDateTime,
  formatDuration,
  formatSha256Display,
  isNativeShopifyDomain,
  resolveDeprecatedScriptTagApps,
  sanitizeAffectedApps,
  severityLabel,
  statusLabel,
} from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { PdfDownloadButton } from "@/components/pdf/pdf-download-button";

const STEP_LABELS: Record<string, string> = {
  home: "1. Accueil",
  product: "2. Page Produit",
  add_to_cart: "3. Ajout Panier",
  checkout: "4. Clic Checkout",
};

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

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    async function fetchAndPoll(): Promise<void> {
      try {
        const data = await getPublicAuditReport(token);
        if (cancelled) return;
        setReport(data);
        setError(null);
        if (data.status === "pending" || data.status === "running") {
          timer = setTimeout(fetchAndPoll, 2500);
        }
      } catch (err) {
        if (cancelled) return;
        setError(
          err instanceof Error
            ? err.message
            : "Rapport d'audit introuvable ou expiré."
        );
      }
    }

    if (
      !initialReport ||
      initialReport.status === "pending" ||
      initialReport.status === "running"
    ) {
      void fetchAndPoll();
    }

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [token, initialReport]);

  async function handleCopyShareUrl(): Promise<void> {
    if (typeof window === "undefined") return;
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Ignore clipboard permission errors
    }
  }

  if (error) {
    return (
      <div className="mx-auto max-w-3xl px-4 py-16">
        <Card className="border-rose-200 bg-rose-50/40">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-rose-700">
              <ShieldAlert className="h-5 w-5" />
              Rapport introuvable
            </CardTitle>
            <CardDescription className="text-rose-700/80">{error}</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  if (!report || report.status === "pending" || report.status === "running") {
    return (
      <div className="mx-auto max-w-3xl px-4 py-20 text-center">
        <Card>
          <CardContent className="py-12">
            <Loader2 className="mx-auto h-10 w-10 animate-spin text-indigo-500" />
            <h1 className="mt-4 font-serif text-2xl text-[#12141c]">
              Simulation du parcours acheteur en cours…
            </h1>
            <p className="mt-2 text-sm text-[#5b6275]">
              {report?.store_domain
                ? `Boutique : ${report.store_domain} — `
                : ""}
              Exécution Chromium Mobile (390×844) &amp; Desktop (1280×800) :{" "}
              Accueil → Produit → Ajout au panier → Clic Checkout (arrêt avant
              paiement).
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  const st = statusLabel(report.status);
  const viewports: ViewportTelemetry[] = report.report_payload?.viewports ?? [];
  const selectedVpTelemetry = viewports.find(
    (vp) => vp.viewport === activeViewport
  );
  const activeVideoUrl =
    activeViewport === "mobile"
      ? report.video_mobile_url
      : report.video_desktop_url;
  const activeScreenshotUrl =
    activeViewport === "mobile"
      ? report.screenshot_mobile_url
      : report.screenshot_desktop_url;
  const activeDiffUrl =
    activeViewport === "mobile"
      ? report.diff_mobile_url
      : report.diff_desktop_url;
  const activeSsimScore =
    activeViewport === "mobile"
      ? report.mobile_ssim_score
      : report.desktop_ssim_score;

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

  return (
    <div className="mx-auto max-w-7xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Top Executive Header */}
      <div className="flex flex-col justify-between gap-4 rounded-3xl border border-slate-200/75 bg-white/90 p-6 shadow-soft backdrop-blur-sm lg:flex-row lg:items-center">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <Badge tone={st.tone} className="px-3 py-1 text-xs">
              {st.label}
            </Badge>
            {report.checkout_hijack_detected ? (
              <Badge tone="danger" className="px-3 py-1 text-xs">
                ALERTE CHECKOUT HIJACKING
              </Badge>
            ) : null}
            {report.consensus_retested ? (
              <Badge tone="info">
                Consensus double-contexte{" "}
                {report.consensus_confirmed ? "confirmé" : "filtré"}
              </Badge>
            ) : null}
          </div>

          <h1 className="font-serif text-3xl font-normal tracking-tight text-[#12141c] sm:text-4xl">
            {report.store_domain}
          </h1>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#5b6275]">
            <span>Audité le {formatDateTime(report.started_at)}</span>
            <span>• Durée : {formatDuration(report.duration_ms)}</span>
            {report.product_used_url ? (
              <a
                href={report.product_used_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-indigo-600 hover:underline"
              >
                Produit testé <ExternalLink className="h-3 w-3" />
              </a>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Button variant="outline" size="md" onClick={handleCopyShareUrl}>
            <Copy className="h-4 w-4" />
            <span>{copied ? "Lien copié !" : "Partager le rapport"}</span>
          </Button>
          <PdfDownloadButton
            report={report}
            variant="primary"
            label="Exporter PDF (Mars 2027)"
          />
        </div>
      </div>

      {/* Clean Isolation Banner */}
      {report.status === "password_protected" ||
      report.status === "bot_challenge" ? (
        <Card className="border-amber-200 bg-amber-50/70">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-amber-900">
              <Lock className="h-5 w-5" />
              {report.status === "password_protected"
                ? "Boutique protégée par mot de passe (/password)"
                : "Protection Anti-Bot Cloudflare détectée"}
            </CardTitle>
            <CardDescription className="text-amber-800">
              Conformément à la politique anti-faux-positif de ScriptSentinel,
              cet état est isolé proprement sans déclencher de fausse alerte de
              panne ni consommer de crédit IA.
            </CardDescription>
          </CardHeader>
        </Card>
      ) : null}

      {/* KPI Metrics Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Intégrité Checkout
            </div>
            <div className="mt-2 flex items-center gap-2">
              {report.checkout_hijack_detected ? (
                <>
                  <ShieldAlert className="h-6 w-6 text-rose-600" />
                  <span className="text-lg font-semibold text-rose-700">
                    Détournement détecté
                  </span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-6 w-6 text-emerald-600" />
                  <span className="text-lg font-semibold text-emerald-700">
                    Whitelist Shopify OK
                  </span>
                </>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Script Tags 1er Mars 2027
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-serif text-3xl text-[#12141c]">
                {deprecatedAppsCount}
              </span>
              <Badge tone={deprecatedAppsCount > 0 ? "warning" : "success"}>
                {deprecatedAppsCount > 0 ? "Migration requise" : "Prêt 2027"}
              </Badge>
            </div>
            {deprecatedAppsCount > 0 ? (
              <div className="mt-1 text-[11px] text-[#5b6275]">
                {deprecatedAppsCount} app(s) distincte(s) •{" "}
                {totalDeprecatedFiles} fichier(s) JS associé(s)
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Scripts Cassés / Erreurs JS
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-serif text-3xl text-[#12141c]">
                {report.broken_scripts_count} / {report.js_errors_count}
              </span>
              {report.duplicate_jquery_detected ? (
                <Badge tone="warning">Doublon jQuery</Badge>
              ) : (
                <Badge tone="neutral">jQuery propre</Badge>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Similarité Visuelle SSIM
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="font-serif text-2xl text-[#12141c]">
                {report.mobile_ssim_score !== null
                  ? `${(report.mobile_ssim_score * 100).toFixed(1)}%`
                  : "Baseline"}
              </span>
              <Badge
                tone={report.visual_anomaly_detected ? "danger" : "success"}
              >
                {report.visual_anomaly_detected
                  ? "Régression SSIM"
                  : "Stable"}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Event-Driven AI / Deterministic Diagnosis */}
      {report.ai_diagnosis ? (
        <Card className="border-indigo-200/80 bg-gradient-to-br from-indigo-50/50 via-white to-white">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2 font-serif text-2xl font-normal text-[#12141c]">
                <Sparkles className="h-5 w-5 text-indigo-500" />
                Diagnostic &amp; Plan de Remédiation
              </CardTitle>
              <div className="flex items-center gap-2">
                <Badge
                  tone={
                    severityLabel(report.ai_diagnosis.severity_assessment).tone
                  }
                >
                  Sévérité :{" "}
                  {severityLabel(report.ai_diagnosis.severity_assessment).label}
                </Badge>
                <Badge tone="info">
                  {report.ai_diagnosis.used_fallback
                    ? "Moteur déterministe Shopify"
                    : report.ai_diagnosis.provider}
                </Badge>
              </div>
            </div>
            <CardDescription className="text-[#3f475e]">
              {report.ai_diagnosis.executive_summary}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-6 md:grid-cols-2">
            <div className="space-y-3 text-sm">
              <div>
                <div className="font-semibold text-[#12141c]">Impact métier</div>
                <p className="text-[#5b6275]">
                  {report.ai_diagnosis.business_impact}
                </p>
              </div>
              <div>
                <div className="font-semibold text-[#12141c]">
                  Cause technique identifiée
                </div>
                <p className="text-[#5b6275]">{report.ai_diagnosis.root_cause}</p>
                {filteredAffectedApps.length > 0 ? (
                  <div className="mt-2.5">
                    <div className="text-xs font-medium text-[#5b6275]">
                      Domaines &amp; applications concernés :
                    </div>
                    <ul
                      role="list"
                      aria-label="Domaines et applications concernés"
                      className="mt-1.5 flex flex-wrap gap-1.5"
                    >
                      {filteredAffectedApps.map((app, idx) => (
                        <li key={app} className="inline-flex items-center">
                          <Badge tone="neutral">{app}</Badge>
                          {idx < filteredAffectedApps.length - 1 ? (
                            <span className="sr-only">, </span>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="space-y-3 text-sm">
              <div className="font-semibold text-[#12141c]">
                Étapes de remédiation recommandées
              </div>
              <ol className="list-decimal space-y-1.5 pl-5 text-[#3f475e]">
                {report.ai_diagnosis.remediation_steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* Dual-Viewport WebM Video Player, Screenshots & Funnel Steps */}
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <CardTitle className="flex items-center gap-2 font-serif text-2xl font-normal">
                <Video className="h-5 w-5 text-indigo-500" />
                Preuve Vidéo WebM &amp; Télémétrie du Parcours Acheteur
              </CardTitle>
              <CardDescription>
                Inspection visuelle et chaîne de redirections Checkout par
                terminal.
              </CardDescription>
            </div>

            <div className="inline-flex rounded-full border border-slate-200/80 bg-slate-100/80 p-1">
              <button
                type="button"
                onClick={() => setActiveViewport("mobile")}
                className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all ${
                  activeViewport === "mobile"
                    ? "bg-white text-[#12141c] shadow-sm"
                    : "text-[#5b6275] hover:text-[#12141c]"
                }`}
              >
                <Smartphone className="h-3.5 w-3.5" />
                Mobile (390×844)
              </button>
              <button
                type="button"
                onClick={() => setActiveViewport("desktop")}
                className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all ${
                  activeViewport === "desktop"
                    ? "bg-white text-[#12141c] shadow-sm"
                    : "text-[#5b6275] hover:text-[#12141c]"
                }`}
              >
                <Monitor className="h-3.5 w-3.5" />
                Desktop (1280×800)
              </button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="grid gap-6 lg:grid-cols-2">
          {/* WebM Player + Visual SSIM Diff */}
          <div className="space-y-4">
            {activeVideoUrl ? (
              <div className="overflow-hidden rounded-2xl border border-slate-200 bg-[#0d122b]">
                <video
                  key={activeVideoUrl}
                  data-testid="webm-video-player"
                  src={activeVideoUrl}
                  controls
                  playsInline
                  preload="metadata"
                  className="max-h-[460px] w-full object-contain"
                >
                  Votre navigateur ne supporte pas la lecture vidéo WebM.
                </video>
              </div>
            ) : (
              <div className="flex min-h-[220px] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 p-6 text-center text-sm text-[#5b6275]">
                <CheckCircle2 className="mb-2 h-7 w-7 text-emerald-600" />
                <p className="font-medium text-[#12141c]">
                  Aucune vidéo WebM conservée pour ce run sain planifié
                </p>
                <p className="mt-1 max-w-sm text-xs text-[#5b6275]">
                  Pour optimiser le stockage et les coûts, ScriptSentinel
                  supprime automatiquement les vidéos des contrôles périodiques
                  sans anomalie.
                </p>
              </div>
            )}

            {activeDiffUrl || activeScreenshotUrl ? (
              <div className="grid gap-3 sm:grid-cols-2">
                {activeScreenshotUrl ? (
                  <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white p-2.5">
                    <div className="mb-1.5 text-xs font-semibold text-[#5b6275]">
                      Capture finale ({activeViewport})
                    </div>
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={activeScreenshotUrl}
                      alt={`Capture ${activeViewport}`}
                      className="max-h-56 w-full rounded-xl object-contain"
                    />
                  </div>
                ) : null}
                {activeDiffUrl ? (
                  <div className="overflow-hidden rounded-2xl border border-rose-200 bg-rose-50/30 p-2.5">
                    <div className="mb-1.5 text-xs font-semibold text-rose-700">
                      Diff visuel SSIM annoté (
                      {activeSsimScore !== null
                        ? `SSIM ${(activeSsimScore * 100).toFixed(1)}%`
                        : "Anomalie"}
                      )
                    </div>
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={activeDiffUrl}
                      alt={`Diff SSIM ${activeViewport}`}
                      className="max-h-56 w-full rounded-xl object-contain"
                    />
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          {/* Funnel Steps & Checkout Redirect Whitelist Chain */}
          <div className="space-y-5">
            <div>
              <h4 className="mb-2.5 text-sm font-semibold text-[#12141c]">
                Étapes du parcours synthétique ({activeViewport})
              </h4>
              {selectedVpTelemetry && selectedVpTelemetry.steps.length > 0 ? (
                <div className="space-y-2">
                  {selectedVpTelemetry.steps.map((step) => (
                    <div
                      key={step.step}
                      className="flex items-center justify-between rounded-2xl border border-slate-200/80 bg-slate-50/70 px-4 py-2.5 text-sm"
                    >
                      <div>
                        <div className="font-medium text-[#12141c]">
                          {STEP_LABELS[step.step] ?? step.step}
                        </div>
                        {step.error ? (
                          <div className="text-xs text-rose-600">{step.error}</div>
                        ) : null}
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs text-[#5b6275]">
                          {formatDuration(step.duration_ms)}
                        </span>
                        <Badge tone={step.success ? "success" : "danger"}>
                          {step.success ? "OK" : "Échec"}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-sm text-[#5b6275]">
                  Aucune étape enregistrée pour ce viewport.
                </p>
              )}
            </div>

            <div>
              <h4 className="mb-2.5 text-sm font-semibold text-[#12141c]">
                Chaîne de redirection Checkout &amp; Whitelist Shopify
              </h4>
              {selectedVpTelemetry &&
              selectedVpTelemetry.checkout_redirect_chain.length > 0 ? (
                <div className="space-y-2">
                  {selectedVpTelemetry.checkout_redirect_chain.map((hop, idx) => (
                    <div
                      key={`${hop.url}-${idx}`}
                      className={`rounded-2xl border p-3.5 text-xs ${
                        hop.whitelisted
                          ? "border-emerald-200 bg-emerald-50/50"
                          : "border-rose-300 bg-rose-50"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[#12141c]">
                          #{idx + 1} • {hop.hostname}
                        </span>
                        <Badge tone={hop.whitelisted ? "success" : "danger"}>
                          {hop.whitelisted
                            ? `Autorisé (${hop.reason})`
                            : `HIJACK BLOQUÉ (${hop.reason})`}
                        </Badge>
                      </div>
                      <div className="mt-1 truncate text-[#5b6275]">
                        {hop.url}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[#5b6275]">
                  Aucune redirection externe observée sur l&apos;étape Checkout.
                </p>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* March 1, 2027 Shopify Script Tags Inventory */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 font-serif text-2xl font-normal">
                <CalendarClock className="h-5 w-5 text-amber-600" />
                Inventaire Shopify Script Tags — Échéance du 1er Mars 2027
              </CardTitle>
              <CardDescription>
                Applications tierces injectées via{" "}
                <code>?shop=…myshopify.com</code> devant migrer vers les Theme
                App Extensions ou Web Pixels avant le 01/03/2027 (domaines
                natifs Shopify exclus).
              </CardDescription>
            </div>
            <div className="flex flex-col items-end gap-0.5">
              <Badge tone={deprecatedApps.length > 0 ? "warning" : "success"}>
                {deprecatedApps.length} application(s) à migrer
              </Badge>
              {deprecatedApps.length > 0 ? (
                <span className="text-[11px] text-[#5b6275]">
                  {totalDeprecatedFiles} fichier(s) JS associé(s)
                </span>
              ) : null}
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {deprecatedApps.length === 0 ? (
            <div className="flex items-center gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/60 p-4 text-sm text-emerald-900">
              <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-600" />
              <span>
                Aucun Script Tag tiers legacy (<code>?shop=…myshopify.com</code>)
                détecté. Votre boutique est conforme pour l&apos;échéance du 1er
                mars 2027.
              </span>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200/80 text-xs uppercase text-[#5b6275]">
                    <th className="py-3 pr-4">Application identifiée</th>
                    <th className="px-4 py-3">Domaine CDN / Scripts</th>
                    <th className="px-4 py-3">Empreinte SHA-256</th>
                    <th className="pl-4 py-3">Action de migration 2027</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {deprecatedApps.map((app) => {
                    const shaInfo = formatSha256Display(app.sha256);
                    return (
                      <tr key={app.group_key} className="align-top">
                        <td className="py-3.5 pr-4">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-[#12141c]">
                              {app.app_name || app.root_domain}
                            </span>
                            {app.scripts_count > 1 ? (
                              <Badge tone="neutral">
                                {app.scripts_count} fichiers JS
                              </Badge>
                            ) : null}
                          </div>
                          {app.app_category ? (
                            <div className="text-xs text-[#5b6275]">
                              {app.app_category}
                            </div>
                          ) : null}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[#3f475e]">
                          <div>
                            {app.hostnames.length > 0
                              ? app.hostnames.join(", ")
                              : app.root_domain}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {app.viewports.join(", ")}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[#5b6275]">
                          {shaInfo.isEmptyPayload ? (
                            <span className="font-sans italic text-amber-700">
                              {shaInfo.label}
                            </span>
                          ) : (
                            <span>{shaInfo.label}</span>
                          )}
                          {app.hash_changed ? (
                            <Badge tone="danger" className="ml-2">
                              Muté
                            </Badge>
                          ) : null}
                        </td>
                        <td className="pl-4 py-3.5 text-xs text-[#3f475e]">
                          {app.migration_hint ||
                            "Activer le bloc App Embed dans Online Store > Themes > Customize puis supprimer le ScriptTag legacy."}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Confirmed Incidents + SHA-256 Third-Party Script Integrity */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 font-serif text-xl font-normal">
              <AlertTriangle className="h-5 w-5 text-rose-600" />
              Incidents &amp; Anomalies ({visibleIncidents.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {visibleIncidents.length === 0 ? (
              <p className="text-sm text-[#5b6275]">
                Aucun incident détecté sur ce parcours synthétique.
              </p>
            ) : (
              visibleIncidents.map((inc) => {
                const sev = severityLabel(inc.severity);
                const evidenceScripts = Array.isArray(inc.evidence?.scripts)
                  ? (inc.evidence.scripts as Array<{
                      url?: string;
                      status_code?: number | null;
                      failure_reason?: string | null;
                      device?: string | null;
                    }>)
                  : [];
                return (
                  <div
                    key={inc.id}
                    className="rounded-2xl border border-slate-200/80 bg-slate-50/50 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Badge tone={sev.tone}>{sev.label}</Badge>
                      {inc.viewport ? (
                        <span className="text-xs uppercase text-slate-400">
                          {inc.viewport}
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-2 font-semibold text-[#12141c]">
                      {inc.title}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#5b6275]">
                      {inc.description}
                    </p>
                    {inc.incident_type === "broken_third_party_script" &&
                    evidenceScripts.length > 0 ? (
                      <ul className="mt-2 space-y-1 rounded-xl bg-white p-2.5 font-mono text-[11px] text-[#3f475e]">
                        {evidenceScripts
                          .filter((item) => Boolean(item.url))
                          .map((item, sIdx) => (
                            <li
                              key={`${item.url}-${sIdx}`}
                              className="flex flex-wrap items-center justify-between gap-2"
                            >
                              <span className="truncate">{item.url}</span>
                              <span className="shrink-0 text-rose-700">
                                {item.failure_reason ||
                                  (item.status_code
                                    ? `HTTP ${item.status_code}`
                                    : "Échec réseau")}{" "}
                                • {item.device || inc.viewport || "mobile"}
                              </span>
                            </li>
                          ))}
                      </ul>
                    ) : null}
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="font-serif text-xl font-normal">
              Empreintes SHA-256 des Scripts Tiers ({thirdPartyScripts.length})
            </CardTitle>
            <CardDescription>
              Surveillance supply-chain contre les injections Magecart et
              scripts orphelins (404/410).
            </CardDescription>
          </CardHeader>
          <CardContent>
            {thirdPartyScripts.length === 0 ? (
              <p className="text-sm text-[#5b6275]">
                Aucun script tiers externe chargé durant le parcours.
              </p>
            ) : (
              <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                {thirdPartyScripts.map((s) => {
                  const shaInfo = formatSha256Display(s.sha256, s.size_bytes);
                  return (
                    <div
                      key={s.id}
                      className="flex items-center justify-between gap-2 rounded-2xl border border-slate-200/80 bg-slate-50/70 px-3.5 py-2.5 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-semibold text-[#12141c]">
                          {s.app_name ? `${s.app_name} (${s.hostname})` : s.hostname}
                        </div>
                        <div className="truncate font-mono text-[11px] text-[#5b6275]">
                          SHA-256 :{" "}
                          {shaInfo.isEmptyPayload ? (
                            <span className="font-sans italic text-amber-700">
                              {shaInfo.label}
                            </span>
                          ) : (
                            shaInfo.label
                          )}{" "}
                          • {s.viewport}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {s.hash_changed ? (
                          <Badge tone="danger">SHA-256 muté</Badge>
                        ) : null}
                        {s.is_broken ? (
                          <Badge tone="danger">
                            HTTP {s.status_code ?? "ERR"}
                          </Badge>
                        ) : (
                          <Badge tone="success">
                            {s.status_code ?? 200}
                          </Badge>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

"use client";

import React from "react";
import {
  CheckCircle2,
  Monitor,
  Route,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Video,
} from "lucide-react";
import type { PublicAuditReport, ViewportTelemetry } from "@/lib/types";
import { formatDuration } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

const STEP_LABELS: Record<string, string> = {
  home: "1. Accueil",
  product: "2. Page Produit",
  add_to_cart: "3. Ajout Panier",
  checkout: "4. Clic Checkout",
};

export function JourneyReplayPanel({
  report,
  activeViewport,
  onChangeViewport,
  compact = false,
}: {
  report: PublicAuditReport;
  activeViewport: "mobile" | "desktop";
  onChangeViewport: (vp: "mobile" | "desktop") => void;
  compact?: boolean;
}): React.ReactElement {
  const viewports: ViewportTelemetry[] = report.report_payload?.viewports ?? [];
  const selectedVp = viewports.find((v) => v.viewport === activeViewport);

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

  const totalStepMs =
    selectedVp?.duration_ms ||
    selectedVp?.steps.reduce((acc, s) => acc + s.duration_ms, 0) ||
    0;

  return (
    <section className="space-y-3.5">
      <article className="ss-panel p-5">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#eef5f1]">
              <Video className="h-4 w-4 text-[#83f0bd]" />
              Preuve Vidéo WebM &amp; Parcours Acheteur
            </h2>
            <p className="mt-1 text-[11px] text-[#7e899f]">
              Inspection visuelle réelle et chaîne de redirections Checkout par
              terminal.
            </p>
          </div>

          <div
            className="ss-glass inline-flex items-center gap-1 rounded-[12px] p-1"
            role="group"
            aria-label="Terminal simulé"
          >
            <button
              type="button"
              onClick={() => onChangeViewport("mobile")}
              className={`inline-flex min-h-[28px] items-center gap-1.5 rounded-[9px] px-3 text-[11px] font-semibold transition-all ${
                activeViewport === "mobile"
                  ? "bg-gradient-to-r from-[#45d6a0]/28 to-[#70d8ec]/18 text-[#e5fff1] shadow-[inset_0_1px_0_rgba(255,255,255,0.1)]"
                  : "text-[#859992] hover:text-[#eef5f1]"
              }`}
            >
              <Smartphone className="h-3.5 w-3.5" />
              Mobile (390×844)
            </button>
            <button
              type="button"
              onClick={() => onChangeViewport("desktop")}
              className={`inline-flex min-h-[28px] items-center gap-1.5 rounded-[9px] px-3 text-[11px] font-semibold transition-all ${
                activeViewport === "desktop"
                  ? "bg-gradient-to-r from-[#45d6a0]/28 to-[#70d8ec]/18 text-[#e5fff1] shadow-[inset_0_1px_0_rgba(255,255,255,0.1)]"
                  : "text-[#859992] hover:text-[#eef5f1]"
              }`}
            >
              <Monitor className="h-3.5 w-3.5" />
              Desktop (1280×800)
            </button>
          </div>
        </div>

        <div
          className={`mt-5 grid gap-5 ${compact ? "lg:grid-cols-2" : "lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]"}`}
        >
          {/* Left: Real WebM Replay + Final Screenshot + SSIM Diff */}
          <div className="min-w-0 space-y-3.5">
            {activeVideoUrl ? (
              <div className="overflow-hidden rounded-[16px] border border-[#aeb8db]/15 bg-[#04060b] p-2">
                <div className="mb-2 flex items-center gap-1.5 px-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#fb8294]/70" />
                  <span className="h-1.5 w-1.5 rounded-full bg-[#f3c575]/70" />
                  <span className="h-1.5 w-1.5 rounded-full bg-[#59d6ac]/70" />
                  <span className="ml-2 truncate rounded-md bg-white/[0.04] px-2.5 py-0.5 font-mono text-[10px] text-[#737e96]">
                    {report.store_domain} · {activeViewport} WebM
                  </span>
                </div>
                <video
                  key={activeVideoUrl}
                  data-testid="webm-video-player"
                  src={activeVideoUrl}
                  controls
                  playsInline
                  preload="metadata"
                  className="max-h-[420px] w-full rounded-[11px] bg-black object-contain"
                >
                  Votre navigateur ne supporte pas la lecture vidéo WebM.
                </video>
              </div>
            ) : report.status === "error" ? (
              <div className="flex min-h-[220px] flex-col items-center justify-center rounded-[16px] border border-dashed border-[#fb8294]/30 bg-[#c2405c]/10 p-6 text-center text-xs text-[#f8b2be]">
                <ShieldAlert className="mb-2 h-7 w-7 text-[#fb8294]" />
                <p className="font-semibold text-[#ffd5dc]">
                  Aucune vidéo disponible (audit interrompu)
                </p>
                <p className="mt-1 max-w-sm text-[11px] text-[#f8b2be]/80">
                  Cet audit ne s&apos;est pas terminé ; relancez un nouvel audit
                  pour obtenir la preuve WebM.
                </p>
              </div>
            ) : (
              <div className="flex min-h-[220px] flex-col items-center justify-center rounded-[16px] border border-dashed border-[#b1bee1]/18 bg-white/[0.02] p-6 text-center text-xs text-[#8992aa]">
                <CheckCircle2 className="mb-2 h-7 w-7 text-[#59d6ac]" />
                <p className="font-semibold text-[#edf0f9]">
                  Aucune vidéo WebM conservée pour ce run sain planifié
                </p>
                <p className="mt-1 max-w-sm text-[11px] text-[#7e899f]">
                  ScriptSentinel supprime automatiquement les vidéos des
                  contrôles périodiques sans anomalie pour optimiser les coûts.
                </p>
              </div>
            )}

            {activeDiffUrl || activeScreenshotUrl ? (
              <div className="grid gap-3 sm:grid-cols-2">
                {activeScreenshotUrl ? (
                  <div className="overflow-hidden rounded-[14px] border border-[var(--line)] bg-[#070a14] p-2.5">
                    <div className="mb-1.5 text-[11px] font-semibold text-[#a5acc0]">
                      Capture finale ({activeViewport})
                    </div>
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={activeScreenshotUrl}
                      alt={`Capture ${activeViewport}`}
                      className="max-h-52 w-full rounded-[10px] object-contain"
                    />
                  </div>
                ) : null}
                {activeDiffUrl ? (
                  <div className="overflow-hidden rounded-[14px] border border-[#fb8294]/30 bg-[#c2405c]/10 p-2.5">
                    <div className="mb-1.5 text-[11px] font-semibold text-[#f38d9e]">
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
                      className="max-h-52 w-full rounded-[10px] object-contain"
                    />
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          {/* Right: Funnel Steps + Checkout Trust Chain */}
          <div className="min-w-0 space-y-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-xs font-bold text-[#c6cade]">
                  <Route className="h-3.5 w-3.5 text-[#83dff0]" />
                  Étapes du parcours
                  <span className="font-normal text-[#78839a]">
                    — {activeViewport === "mobile" ? "Mobile 390×844" : "Desktop 1280×800"}
                  </span>
                </h3>
              </div>

              {selectedVp && selectedVp.steps.length > 0 ? (
                <div className="mt-3 grid gap-2">
                  {selectedVp.steps.map((step, idx) => (
                    <div
                      key={step.step}
                      className="flex items-center gap-2.5 rounded-[12px] border border-[#abb6d6]/10 bg-white/[0.02] px-3 py-2.5"
                    >
                      <span className="grid h-5 w-5 shrink-0 place-items-center rounded-[7px] bg-[#45d6a0]/15 text-[10px] font-bold text-[#83f0bd]">
                        {idx + 1}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-semibold text-[#cdd2e0]">
                          {STEP_LABELS[step.step] ?? step.step}
                        </div>
                        {step.error ? (
                          <div className="truncate text-[10px] text-[#f38d9e]">
                            {step.error}
                          </div>
                        ) : null}
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-[#7d889f]">
                        {formatDuration(step.duration_ms)}
                      </span>
                      <span
                        className={`rounded-[7px] border px-2 py-0.5 text-[9px] font-bold ${
                          step.success
                            ? "border-[#4dcda0]/20 bg-[#31a67e]/10 text-[#5fd4ab]"
                            : "border-[#f37e96]/30 bg-[#ce415f]/15 text-[#f38d9e]"
                        }`}
                      >
                        {step.success ? "OK" : "Échec"}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-2 text-xs text-[#7e899f]">
                  Aucune étape enregistrée pour ce viewport.
                </p>
              )}

              <div className="mt-3 flex items-center justify-between rounded-[12px] border border-[#abb6d6]/10 bg-white/[0.02] px-3.5 py-2.5">
                <div>
                  <div className="text-[10px] text-[#778199]">Temps total</div>
                  <div className="font-display text-sm font-bold text-[#dbe0ed]">
                    {formatDuration(totalStepMs)}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[10px] text-[#778199]">
                    Redirections autorisées
                  </div>
                  <div className="font-display text-sm font-bold text-[#dbe0ed]">
                    {selectedVp
                      ? `${selectedVp.checkout_redirect_chain.filter((h) => h.whitelisted).length} / ${selectedVp.checkout_redirect_chain.length}`
                      : "0 / 0"}
                  </div>
                </div>
              </div>
            </div>

            {/* Shopify Whitelist Chain */}
            <div>
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-xs font-bold text-[#c6cade]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#59d6ac]" />
                  Chaîne de confiance Shopify
                </h3>
                <Badge
                  tone={report.checkout_hijack_detected ? "danger" : "success"}
                >
                  {report.checkout_hijack_detected
                    ? "Hijack détecté"
                    : "Whitelist OK"}
                </Badge>
              </div>

              {selectedVp && selectedVp.checkout_redirect_chain.length > 0 ? (
                <div className="mt-2.5 max-w-full overflow-hidden rounded-[13px] border border-[var(--line)]">
                  {selectedVp.checkout_redirect_chain.map((hop, idx) => (
                    <div
                      key={`${hop.url}-${idx}`}
                      className={`flex min-w-0 flex-wrap items-center gap-2.5 border-b border-[#a3afd3]/10 px-3 py-2.5 last:border-b-0 ${
                        hop.whitelisted ? "bg-white/[0.015]" : "bg-[#c2405c]/12"
                      }`}
                    >
                      <span className="grid h-5 w-5 shrink-0 place-items-center rounded-[7px] bg-[#45d6a0]/15 text-[10px] font-bold text-[#83f0bd]">
                        {idx + 1}
                      </span>
                      <div className="min-w-0 flex-1 overflow-hidden">
                        <div className="truncate font-mono text-[11px] text-[#d3d8e7]">
                          {hop.hostname}
                        </div>
                        <div
                          title={hop.url}
                          className="truncate text-[10px] text-[#76829a]"
                        >
                          {hop.url}
                        </div>
                      </div>
                      <Badge
                        tone={hop.whitelisted ? "success" : "danger"}
                        className="shrink-0"
                      >
                        {hop.whitelisted
                          ? `Autorisé (${hop.reason})`
                          : `HIJACK BLOQUÉ (${hop.reason})`}
                      </Badge>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-2 text-xs text-[#7e899f]">
                  Aucune redirection externe observée sur l&apos;étape Checkout.
                </p>
              )}
            </div>
          </div>
        </div>
      </article>
    </section>
  );
}

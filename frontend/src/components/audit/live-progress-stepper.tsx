"use client";

import React, { useEffect } from "react";
import { AiReadinessCard } from "@/components/audit/ai-readiness-card";
import { getPublicAuditReport } from "@/lib/api";
import { useApiKey } from "@/lib/auth-store";
import type { AuditProgressStep, PublicAuditReport } from "@/lib/types";

const PHASES = [
  { key: "product_discovery", label: "Détection du produit" },
  { key: "mobile_scan", label: "Scan mobile · 390 × 844" },
  { key: "desktop_scan", label: "Scan desktop · 1280 × 800" },
  { key: "analysis", label: "Analyse des résultats" },
] as const;

const POLL_DELAYS_MS = [900, 1_400, 2_200, 3_500, 5_000];

const STEP_LABELS: Record<AuditProgressStep, string> = {
  queued: "Dans la file d’attente",
  product_discovery: "Détection du produit",
  mobile_scan: "Scan mobile · 390 × 844",
  desktop_scan: "Scan desktop · 1280 × 800",
  analysis: "Analyse des résultats",
  complete: "Audit terminé",
  failed: "Audit interrompu",
};

export function LiveProgressStepper({
  token,
  report,
  shouldPoll,
  onReport,
  onError,
}: {
  token: string;
  report: PublicAuditReport | null;
  shouldPoll: boolean;
  onReport: (report: PublicAuditReport) => void;
  onError: (message: string | null) => void;
}): React.ReactElement {
  const apiKey = useApiKey();

  useEffect(() => {
    if (!shouldPoll) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let lastSignature = "";
    let delayIndex = 0;

    async function poll(): Promise<void> {
      try {
        const nextReport = apiKey
          ? await getPublicAuditReport(token, apiKey)
          : await getPublicAuditReport(token);
        if (cancelled) return;

        const signature = [
          nextReport.status,
          nextReport.progress_step,
          nextReport.progress_percent,
          JSON.stringify(
            nextReport.ai_readiness ?? nextReport.partial_results?.ai_readiness
          ),
        ].join("|");
        delayIndex =
          signature === lastSignature
            ? Math.min(delayIndex + 1, POLL_DELAYS_MS.length - 1)
            : 0;
        lastSignature = signature;
        onReport(nextReport);
        onError(null);

        if (nextReport.status === "pending" || nextReport.status === "running") {
          timer = setTimeout(poll, POLL_DELAYS_MS[delayIndex]);
        }
      } catch (error) {
        if (cancelled) return;
        onError(
          error instanceof Error
            ? error.message
            : "Rapport d’audit introuvable ou expiré."
        );
      }
    }

    void poll();
    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
    };
  }, [apiKey, onError, onReport, shouldPoll, token]);

  const progressStep = report?.progress_step ?? "queued";
  const currentPhase =
    progressStep === "complete"
      ? PHASES.length
      : progressStep === "failed"
        ? Math.max(PHASES.findIndex((phase) => phase.key === "analysis"), 0)
        : PHASES.findIndex((phase) => phase.key === progressStep);
  const progressPercent = Math.min(
    100,
    Math.max(0, report?.progress_percent ?? 0)
  );
  const readiness =
    report?.ai_readiness ?? report?.partial_results?.ai_readiness ?? null;

  return (
    <div className="mx-auto max-w-4xl space-y-5 py-6">
      <section
        aria-label="Progression de l’audit"
        className="ss-panel p-6 sm:p-8"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="flex items-center gap-2 font-mono text-[10px] font-bold uppercase tracking-[0.18em] text-[#83f0bd]">
              <span className="h-2 w-2 animate-pulse rounded-full bg-[#83f0bd] shadow-[0_0_10px_#83f0bd]" />
              Surveillance synthétique · live
            </p>
            <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-[#f3f4fa]">
              Audit de boutique en cours
            </h1>
            <p className="mt-1 text-sm text-[#8790a7]">
              {report?.store_domain ?? "Préparation de la boutique"}
            </p>
          </div>
          <span className="ss-glass rounded-[12px] px-3 py-1.5 font-mono text-sm font-bold tabular-nums text-[#83f0bd]">
            {progressPercent}%
          </span>
        </div>

        <div
          aria-label={`Progression ${progressPercent}%`}
          aria-valuemax={100}
          aria-valuemin={0}
          aria-valuenow={progressPercent}
          className="mt-6 h-2 overflow-hidden rounded-full bg-white/[0.06]"
          role="progressbar"
        >
          <div
            className="h-full rounded-full bg-gradient-to-r from-[#5de7ad] via-[#83f0bd] to-[#70d8ec] transition-[width] duration-500 ease-out"
            style={{ width: `${progressPercent}%` }}
          />
        </div>

        <p className="mt-3 font-mono text-xs text-[#8992aa]">
          {STEP_LABELS[progressStep]}
        </p>

        <ol className="mt-6 grid gap-2.5">
          {PHASES.map((phase, index) => {
            const complete = index < currentPhase;
            const active =
              index === currentPhase &&
              progressStep !== "complete" &&
              progressStep !== "failed";
            return (
              <li
                key={phase.key}
                aria-current={active ? "step" : undefined}
                className={`flex items-center gap-3 rounded-[13px] border px-3.5 py-2.5 transition-colors ${
                  active
                    ? "border-[#83f0bd]/30 bg-[#45d6a0]/10"
                    : complete
                      ? "border-[#56d6a8]/20 bg-[#2fa67e]/8"
                      : "border-[#bde2d8]/10 bg-white/[0.02]"
                }`}
              >
                <span
                  className={`grid h-6 w-6 shrink-0 place-items-center rounded-[8px] border font-mono text-[10px] font-bold ${
                    complete
                      ? "border-[#56d6a8]/35 bg-[#2fa67e]/15 text-[#6de0b5]"
                      : active
                        ? "border-[#83f0bd]/45 bg-[#45d6a0]/20 text-[#83f0bd]"
                        : "border-[#bde2d8]/15 bg-white/[0.03] text-[#667771]"
                  }`}
                >
                  {complete ? "✓" : index + 1}
                </span>
                <span
                  className={`text-xs font-semibold ${
                    active
                      ? "text-[#f2f4fb]"
                      : complete
                        ? "text-[#b5f2db]"
                        : "text-[#68728b]"
                  }`}
                >
                  {phase.label}
                </span>
                {active ? (
                  <span className="ml-auto rounded-[8px] border border-[#83f0bd]/25 bg-[#45d6a0]/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider text-[#83f0bd]">
                    En cours
                  </span>
                ) : complete ? (
                  <span className="ml-auto rounded-[8px] border border-[#56d6a8]/20 bg-[#2fa67e]/10 px-2 py-0.5 font-mono text-[10px] font-bold text-[#6de0b5]">
                    OK
                  </span>
                ) : null}
              </li>
            );
          })}
        </ol>
      </section>

      {readiness ? <AiReadinessCard result={readiness} /> : null}
    </div>
  );
}

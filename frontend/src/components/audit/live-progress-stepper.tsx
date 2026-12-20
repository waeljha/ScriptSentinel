"use client";

import React, { useEffect } from "react";
import { AiReadinessCard } from "@/components/audit/ai-readiness-card";
import { getPublicAuditReport } from "@/lib/api";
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
  useEffect(() => {
    if (!shouldPoll) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let lastSignature = "";
    let delayIndex = 0;

    async function poll(): Promise<void> {
      try {
        const nextReport = await getPublicAuditReport(token);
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
  }, [onError, onReport, shouldPoll, token]);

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
    <div className="min-h-screen bg-[#09090B] px-4 py-16">
      <div className="mx-auto max-w-3xl space-y-5">
        <section
          aria-label="Progression de l’audit"
          className="rounded-2xl border border-zinc-800 bg-[#111113] p-6 text-zinc-100 shadow-none sm:p-8"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-zinc-500">
                Surveillance synthétique · live
              </p>
              <h1 className="mt-2 text-xl font-semibold tracking-tight">
                Audit de boutique en cours
              </h1>
              <p className="mt-1 text-sm text-zinc-400">
                {report?.store_domain ?? "Préparation de la boutique"}
              </p>
            </div>
            <span className="rounded border border-zinc-700 bg-[#0d0d0f] px-2.5 py-1 font-mono text-xs tabular-nums text-zinc-300">
              {progressPercent}%
            </span>
          </div>

          <div
            aria-label={`Progression ${progressPercent}%`}
            aria-valuemax={100}
            aria-valuemin={0}
            aria-valuenow={progressPercent}
            className="mt-6 h-1.5 overflow-hidden rounded-full bg-zinc-800"
            role="progressbar"
          >
            <div
              className="h-full rounded-full bg-emerald-400 transition-[width] duration-500 ease-out"
              style={{ width: `${progressPercent}%` }}
            />
          </div>

          <p className="mt-3 font-mono text-xs text-zinc-400">
            {STEP_LABELS[progressStep]}
          </p>

          <ol className="mt-6 space-y-3">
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
                  className="flex items-center gap-3"
                >
                  <span
                    className={`grid h-6 w-6 shrink-0 place-items-center rounded-full border font-mono text-[10px] ${
                      complete
                        ? "border-emerald-700 bg-emerald-950 text-emerald-300"
                        : active
                          ? "border-emerald-500 bg-emerald-950/50 text-emerald-200"
                          : "border-zinc-700 bg-[#0d0d0f] text-zinc-600"
                    }`}
                  >
                    {complete ? "✓" : index + 1}
                  </span>
                  <span
                    className={`text-sm ${
                      active
                        ? "text-zinc-100"
                        : complete
                          ? "text-zinc-400"
                          : "text-zinc-600"
                    }`}
                  >
                    {phase.label}
                  </span>
                  {active ? (
                    <span className="ml-auto font-mono text-[10px] uppercase tracking-wider text-emerald-400">
                      En cours
                    </span>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </section>

        {readiness ? <AiReadinessCard result={readiness} /> : null}
      </div>
    </div>
  );
}

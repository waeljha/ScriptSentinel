"use client";

import React, { useMemo, useState } from "react";
import { Sparkles } from "lucide-react";
import type { PublicAuditReport, ViewportTelemetry } from "@/lib/types";
import { formatDuration } from "@/lib/utils";
import { computeAiReadinessScore, healthScoreCaption } from "./report-helpers";

type ChartMetric = "steps" | "scripts" | "score";

export function OverviewHealthPanel({
  report,
  healthScore,
  thirdPartyCount,
  deprecatedAppsCount,
  activeViewport,
}: {
  report: PublicAuditReport;
  healthScore: number;
  thirdPartyCount: number;
  deprecatedAppsCount: number;
  activeViewport: "mobile" | "desktop";
}): React.ReactElement {
  const [chartMetric, setChartMetric] = useState<ChartMetric>("steps");

  const caption = healthScoreCaption(healthScore, report.status);
  const readiness =
    report.ai_readiness ?? report.partial_results?.ai_readiness ?? null;
  const aiScore = computeAiReadinessScore(readiness);

  const viewports: ViewportTelemetry[] = report.report_payload?.viewports ?? [];
  const vp =
    viewports.find((v) => v.viewport === activeViewport) ?? viewports[0];

  const chartData = useMemo(() => {
    if (chartMetric === "steps") {
      const steps = vp?.steps ?? [];
      const values =
        steps.length > 0
          ? steps.map((s) => Math.max(50, s.duration_ms))
          : [400, 600, 450, 700];
      const labels =
        steps.length > 0
          ? steps.map((s) =>
              s.step === "home"
                ? "Accueil"
                : s.step === "product"
                  ? "Produit"
                  : s.step === "add_to_cart"
                    ? "Panier"
                    : "Checkout"
            )
          : ["Accueil", "Produit", "Panier", "Checkout"];
      const totalMs = values.reduce((a, b) => a + b, 0);
      return {
        title: `Temps par étape (${activeViewport})`,
        value: formatDuration(vp?.duration_ms || totalMs),
        delta: vp?.status === "healthy" ? "Fluide" : "Vérifié",
        legend: "Durée étape (ms)",
        values,
        labels,
      };
    }

    if (chartMetric === "scripts") {
      const mobileScripts = report.scripts.filter(
        (s) => s.viewport === "mobile"
      ).length;
      const desktopScripts = report.scripts.filter(
        (s) => s.viewport === "desktop"
      ).length;
      return {
        title: "Répartition des scripts détectés",
        value: `${thirdPartyCount} tiers`,
        delta: `${deprecatedAppsCount} migration(s) 2027`,
        legend: "Scripts observés",
        values: [
          Math.max(1, mobileScripts),
          Math.max(1, desktopScripts),
          Math.max(0, thirdPartyCount),
          Math.max(0, deprecatedAppsCount),
          Math.max(0, report.broken_scripts_count),
        ],
        labels: ["Mobile", "Desktop", "Tiers", "2027", "Erreurs"],
      };
    }

    // Score breakdown profile
    const checkoutScore = report.checkout_hijack_detected ? 15 : 100;
    const scriptsScore = Math.max(20, 100 - report.broken_scripts_count * 18);
    const migScore = Math.max(25, 100 - deprecatedAppsCount * 12);
    const ssimScore =
      report.mobile_ssim_score !== null
        ? Math.round(report.mobile_ssim_score * 100)
        : 95;
    const aiVal = aiScore ?? 80;
    return {
      title: "Profil de fiabilité technique",
      value: `${healthScore}`,
      delta: "/ 100",
      legend: "Indice par pilier",
      values: [checkoutScore, scriptsScore, migScore, ssimScore, aiVal, healthScore],
      labels: ["Checkout", "Scripts", "2027", "SSIM", "IA", "Global"],
    };
  }, [
    chartMetric,
    vp,
    activeViewport,
    report,
    thirdPartyCount,
    deprecatedAppsCount,
    aiScore,
    healthScore,
  ]);

  const svgGeometry = useMemo(() => {
    const vals = chartData.values;
    const maxVal = Math.max(...vals, 1);
    const minVal = Math.min(...vals, 0);
    const span = Math.max(maxVal - minVal, 1);
    const pts = vals.map((v, i) => ({
      x: vals.length === 1 ? 250 : 12 + (i * 476) / (vals.length - 1),
      y: 100 - ((v - minVal) / span) * 76,
    }));
    let d = `M${pts[0].x} ${pts[0].y}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const mid = (pts[i].x + pts[i + 1].x) / 2;
      d += ` C${mid} ${pts[i].y},${mid} ${pts[i + 1].y},${pts[i + 1].x} ${pts[i + 1].y}`;
    }
    const fill = `${d} L${pts[pts.length - 1].x} 112 L${pts[0].x} 112 Z`;
    return { pts, d, fill };
  }, [chartData.values]);

  const ringDeg = Math.round((healthScore / 100) * 360);
  const ringBg =
    caption.tone === "red"
      ? `conic-gradient(from 220deg, #ff4d6d 0deg, #ff8497 ${ringDeg}deg, rgba(189,226,216,0.12) ${ringDeg + 2}deg 360deg)`
      : `conic-gradient(from 220deg, #45d6a0 0deg, #70d8ec ${Math.round(ringDeg * 0.65)}deg, #83f0bd ${ringDeg}deg, rgba(189,226,216,0.12) ${ringDeg + 2}deg 360deg)`;

  return (
    <article className="ss-panel p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#eef5f1]">
            <Sparkles className="h-4 w-4 text-[#83f0bd]" />
            Vue d&apos;ensemble
          </h2>
          <p className="mt-1 text-[11px] text-[#7e899f]">
            Santé technique, intégrité checkout et performances du parcours
            synthétique.
          </p>
        </div>
        <span className="rounded-[10px] border border-[var(--line)] bg-white/[0.025] px-2.5 py-1.5 text-[10px] font-semibold text-[#99a2b7]">
          Dual-Viewport
        </span>
      </div>

      <div className="mt-5 grid items-center gap-5 sm:grid-cols-[175px_minmax(0,1fr)]">
        {/* Score Ring */}
        <div className="flex flex-row items-center gap-4 border-b border-[var(--line)] pb-4 sm:min-h-[168px] sm:flex-col sm:justify-center sm:border-b-0 sm:border-r sm:pb-0 sm:pr-4">
          <div
            className="ss-score-ring h-[118px] w-[118px] shrink-0 sm:h-[130px] sm:w-[130px]"
            style={{ background: ringBg }}
          >
            <div className="relative z-10 flex flex-col items-center">
              <strong className="font-display text-3xl font-extrabold tracking-[-0.06em] text-white sm:text-[34px]">
                {healthScore}
              </strong>
              <span className="mt-1 text-[10px] text-[#818ba2]">sur 100</span>
            </div>
          </div>
          <span
            className={`text-xs font-bold sm:mt-1 ${
              caption.tone === "green"
                ? "text-[#61d9b3]"
                : caption.tone === "amber"
                  ? "text-[#ebbd74]"
                  : "text-[#fb8294]"
            }`}
          >
            {caption.label}
          </span>
        </div>

        {/* Interactive SVG Telemetry Chart */}
        <div className="min-w-0">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-[#a9b0c2]">
              {chartData.title}
            </span>
            <span className="font-display text-sm font-bold text-[#e9ebf5]">
              {chartData.value}{" "}
              <span className="ml-1 font-sans text-[10px] font-semibold text-[#62d5ae]">
                {chartData.delta}
              </span>
            </span>
          </div>

          <div
            className="my-2 flex items-center gap-1"
            role="group"
            aria-label="Métrique du graphique"
          >
            {(
              [
                ["steps", "Étapes"],
                ["scripts", "Scripts"],
                ["score", "Piliers"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setChartMetric(key)}
                className={`min-h-[26px] rounded-[8px] border px-2.5 text-[10px] font-bold transition-all ${
                  chartMetric === key
                    ? "border-[#83f0bd]/25 bg-gradient-to-r from-[#45d6a0]/20 to-[#70d8ec]/10 text-[#d5ffea]"
                    : "border-transparent text-[#859992] hover:bg-white/[0.035] hover:text-[#d5ffea]"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <svg
            className="h-[118px] w-full overflow-visible"
            viewBox="0 0 500 124"
            preserveAspectRatio="none"
            aria-label={chartData.title}
          >
            <defs>
              <linearGradient id="ssChartFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#83f0bd" stopOpacity="0.22" />
                <stop offset="100%" stopColor="#83f0bd" stopOpacity="0" />
              </linearGradient>
              <linearGradient id="ssChartLine" x1="0" y1="0" x2="1" y2="0">
                <stop stopColor="#5de7ad" />
                <stop offset="55%" stopColor="#83f0bd" />
                <stop offset="100%" stopColor="#70d8ec" />
              </linearGradient>
            </defs>
            <path
              d="M0 96H500M0 64H500M0 32H500"
              stroke="rgba(162,174,211,0.09)"
              strokeDasharray="3 5"
              fill="none"
            />
            <path d={svgGeometry.fill} fill="url(#ssChartFill)" />
            <path
              d={svgGeometry.d}
              fill="none"
              stroke="url(#ssChartLine)"
              strokeWidth="2.5"
              strokeLinecap="round"
            />
            {svgGeometry.pts.map((pt, idx) => (
              <g key={idx}>
                <circle
                  cx={pt.x}
                  cy={pt.y}
                  r={idx === svgGeometry.pts.length - 1 ? 4 : 2.5}
                  fill={
                    idx === svgGeometry.pts.length - 1 ? "#83f0bd" : "#45d6a0"
                  }
                  stroke="#17212b"
                  strokeWidth="2"
                />
                <text
                  x={pt.x}
                  y="122"
                  textAnchor={
                    idx === 0
                      ? "start"
                      : idx === svgGeometry.pts.length - 1
                        ? "end"
                        : "middle"
                  }
                  fill="#6e7890"
                  fontSize="9"
                >
                  {chartData.labels[idx]}
                </text>
              </g>
            ))}
          </svg>

          <div className="mt-1 flex gap-4 text-[10px] text-[#758097]">
            <span className="inline-flex items-center gap-1.5">
              <i className="inline-block h-1.5 w-1.5 rounded-full bg-[#83f0bd]" />
              {chartData.legend}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <i className="inline-block h-1.5 w-1.5 rounded-full bg-[#56627a]" />
              Objectif 90
            </span>
          </div>
        </div>
      </div>

      {/* 3 Bottom Health Tiles */}
      <div className="mt-5 grid grid-cols-1 gap-2 sm:grid-cols-3">
        <div className="rounded-[13px] border border-[#a4b0d5]/10 bg-white/[0.02] p-3">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#78839a]">
            Checkout
          </div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#dce1ed]">
              {report.checkout_hijack_detected
                ? "Détournement"
                : "Whitelist OK"}
            </span>
            <span
              className={`rounded-[7px] border px-2 py-0.5 text-[9px] font-bold ${
                report.checkout_hijack_detected
                  ? "border-[#f37e96]/30 bg-[#ce415f]/15 text-[#f38d9e]"
                  : "border-[#55cfa6]/20 bg-[#31a67e]/10 text-[#5fd2aa]"
              }`}
            >
              {report.checkout_hijack_detected ? "Critique" : "Sûr"}
            </span>
          </div>
        </div>

        <div className="rounded-[13px] border border-[#a4b0d5]/10 bg-white/[0.02] p-3">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#78839a]">
            Scripts tiers
          </div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#dce1ed]">
              {thirdPartyCount} détecté{thirdPartyCount > 1 ? "s" : ""}
            </span>
            <span
              className={`rounded-[7px] border px-2 py-0.5 text-[9px] font-bold ${
                deprecatedAppsCount > 0 || report.broken_scripts_count > 0
                  ? "border-[#ebbd74]/20 bg-[#a97a2a]/10 text-[#ebbd74]"
                  : "border-[#55cfa6]/20 bg-[#31a67e]/10 text-[#5fd2aa]"
              }`}
            >
              {deprecatedAppsCount > 0 || report.broken_scripts_count > 0
                ? "À revoir"
                : "Propre"}
            </span>
          </div>
        </div>

        <div className="rounded-[13px] border border-[#a4b0d5]/10 bg-white/[0.02] p-3">
          <div className="text-[9px] font-bold uppercase tracking-wider text-[#78839a]">
            Visibilité IA
          </div>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[#dce1ed]">
              {aiScore !== null ? `${aiScore} %` : "N/A"}
            </span>
            <span
              className={`rounded-[7px] border px-2 py-0.5 text-[9px] font-bold ${
                aiScore !== null && aiScore >= 70
                  ? "border-[#55cfa6]/20 bg-[#31a67e]/10 text-[#5fd2aa]"
                  : "border-[#ebbd74]/20 bg-[#a97a2a]/10 text-[#ebbd74]"
              }`}
            >
              {aiScore !== null && aiScore >= 70 ? "Bon" : "Partiel"}
            </span>
          </div>
        </div>
      </div>
    </article>
  );
}

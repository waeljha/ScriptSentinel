import React from "react";
import type {
  AiBotAccessStatus,
  AiBotName,
  AiReadinessResult,
} from "@/lib/types";

const BOT_ORDER: readonly AiBotName[] = [
  "GPTBot",
  "OAI-SearchBot",
  "PerplexityBot",
  "Google-Extended",
];

const STRUCTURED_DATA_TYPES = [
  "Product",
  "Offer",
  "AggregateRating",
  "BreadcrumbList",
] as const;

const BOT_LABELS: Record<AiBotAccessStatus, string> = {
  allowed: "AUTORISÉ",
  disallowed: "BLOQUÉ",
  unspecified: "NON SPÉCIFIÉ",
  unknown: "INCONNU",
};

const BOT_TONES: Record<AiBotAccessStatus, string> = {
  allowed: "border-emerald-900/80 bg-emerald-950/50 text-emerald-300",
  disallowed: "border-rose-900/80 bg-rose-950/50 text-rose-300",
  unspecified: "border-zinc-700 bg-zinc-900/60 text-zinc-300",
  unknown: "border-amber-900/80 bg-amber-950/40 text-amber-300",
};

const SHOPIFY_GUIDE = [
  "Publier /llms.txt à la racine avec des liens vers vos produits, collections et politiques clés.",
  "Exposer des données structurées JSON-LD complètes (Product, Offer, AggregateRating, BreadcrumbList).",
  "Vérifier robots.txt pour autoriser explicitement les robots IA souhaités par la boutique.",
];

function httpStatusLabel(statusCode: number | null): string {
  if (statusCode === null) return "INDISPONIBLE";
  if (statusCode >= 200 && statusCode < 300) return `DISPONIBLE (${statusCode})`;
  if (statusCode === 404 || statusCode === 410) return `ABSENT (${statusCode})`;
  return `HTTP ${statusCode}`;
}

export function AiReadinessCard({
  result,
}: {
  result: AiReadinessResult;
}): React.ReactElement {
  const unavailable = result.status === "unavailable";
  const detectedTypes = STRUCTURED_DATA_TYPES.filter(
    (type) => result.structured_data?.[type]
  );

  return (
    <section
      aria-labelledby="ai-readiness-title"
      className="rounded-2xl border border-zinc-800 bg-[#111113] text-zinc-100 shadow-none"
    >
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 px-5 py-4">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-zinc-500">
            Analyse de découvrabilité
          </p>
          <h2
            id="ai-readiness-title"
            className="mt-1 text-lg font-semibold tracking-tight text-zinc-100"
          >
            AI Readiness
          </h2>
        </div>
        {result.dawn_os2_structured_data ? (
          <span className="rounded border border-emerald-900/80 bg-emerald-950/50 px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-emerald-300">
            Dawn / OS 2.0 natif
          </span>
        ) : null}
      </header>

      {unavailable ? (
        <div className="p-5 text-sm text-zinc-400">
          Les signaux AI Readiness n&apos;ont pas pu être collectés lors de cet
          audit ({result.error ?? "source indisponible"}).
        </div>
      ) : (
        <div className="grid gap-5 p-5 lg:grid-cols-[1.1fr_0.9fr]">
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Politique robots.txt
              </h3>
              <span className="font-mono text-[10px] text-zinc-500">
                {httpStatusLabel(result.robots_txt_status)}
              </span>
            </div>
            <ul className="divide-y divide-zinc-800 overflow-hidden rounded-xl border border-zinc-800">
              {BOT_ORDER.map((bot) => {
                const status: AiBotAccessStatus =
                  result.robots_bots?.[bot] ?? "unknown";
                return (
                  <li
                    key={bot}
                    className="flex items-center justify-between gap-3 bg-[#0d0d0f] px-3.5 py-2.5"
                  >
                    <span className="font-mono text-xs text-zinc-300">
                      {bot}
                    </span>
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[9px] tracking-wide ${BOT_TONES[status]}`}
                    >
                      {BOT_LABELS[status]}
                    </span>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-1">
            <div className="rounded-xl border border-zinc-800 bg-[#0d0d0f] p-3.5">
              <div className="flex items-center justify-between gap-3">
                <span className="font-mono text-xs text-zinc-400">
                  /llms.txt
                </span>
                <span className="font-mono text-[10px] text-zinc-300">
                  {httpStatusLabel(result.llms_txt_status)}
                </span>
              </div>
              {result.llms_txt_remediation_hint ? (
                <p className="mt-2 text-[11px] leading-relaxed text-zinc-400">
                  {result.llms_txt_remediation_hint}
                </p>
              ) : null}
            </div>

            <div className="rounded-xl border border-zinc-800 bg-[#0d0d0f] p-3.5">
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs text-zinc-400">JSON-LD Shopify</span>
                <span className="font-mono text-[10px] text-zinc-300">
                  {detectedTypes.length} / {STRUCTURED_DATA_TYPES.length}
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {STRUCTURED_DATA_TYPES.map((schemaType) => {
                  const present = Boolean(result.structured_data?.[schemaType]);
                  return (
                    <span
                      key={schemaType}
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                        present
                          ? "border-emerald-900/80 bg-emerald-950/50 text-emerald-300"
                          : "border-zinc-800 bg-zinc-900/50 text-zinc-500"
                      }`}
                    >
                      {schemaType}
                    </span>
                  );
                })}
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-[#0d0d0f] p-3.5">
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs text-zinc-400">TTFB mobile</span>
                <span className="font-mono text-sm tabular-nums text-zinc-100">
                  {result.mobile_ttfb_ms === null
                    ? "—"
                    : `${result.mobile_ttfb_ms} ms`}
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="border-t border-zinc-800 px-5 py-4">
        <h3 className="font-mono text-[10px] uppercase tracking-[0.18em] text-zinc-500">
          Guide Shopify · statique
        </h3>
        <ul className="mt-2 grid gap-2 text-xs leading-relaxed text-zinc-400 md:grid-cols-3">
          {SHOPIFY_GUIDE.map((item) => (
            <li key={item} className="border-l border-zinc-700 pl-3">
              {item}
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

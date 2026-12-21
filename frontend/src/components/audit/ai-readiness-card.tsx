import React from "react";
import { Check, Globe, Sparkles } from "lucide-react";
import type {
  AiBotAccessStatus,
  AiBotName,
  AiReadinessResult,
} from "@/lib/types";
import { computeAiReadinessScore } from "./report-helpers";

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
  allowed: "border-[#4fd0a1]/20 bg-[#31a67e]/10 text-[#5bd2a7]",
  disallowed: "border-[#f37e96]/30 bg-[#ce415f]/15 text-[#f38d9e]",
  unspecified: "border-[#a1adcf]/20 bg-white/[0.04] text-[#9aa4b9]",
  unknown: "border-[#ebbd74]/25 bg-[#a97a2a]/12 text-[#ebbd74]",
};

const SHOPIFY_GUIDE = [
  {
    num: "01",
    title: "Publier un fichier /llms.txt à la racine du site",
    body: "Ajoutez une courte carte du site listant vos produits phares, collections et pages de politique pour guider les moteurs IA.",
    chip: "/llms.txt → collections & politiques clés",
  },
  {
    num: "02",
    title: "Compléter les données structurées JSON-LD Shopify",
    body: "Exposez Product, Offer, AggregateRating et BreadcrumbList afin d'enrichir la compréhension catalogue par les agents.",
    chip: "application/ld+json → Product / Offer",
  },
  {
    num: "03",
    title: "Vérifier la politique robots.txt pour les crawlers IA",
    body: "Autorisez explicitement les robots IA souhaités (GPTBot, OAI-SearchBot, PerplexityBot, Google-Extended) dans robots.txt.liquid.",
    chip: "robots.txt.liquid → User-agent",
  },
];

function httpStatusLabel(statusCode: number | null): string {
  if (statusCode === null) return "INDISPONIBLE";
  if (statusCode >= 200 && statusCode < 300) return `HTTP ${statusCode}`;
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
  const aiScore = computeAiReadinessScore(result);

  return (
    <section aria-labelledby="ai-readiness-title" className="space-y-3.5">
      <div className="grid gap-3.5 lg:grid-cols-[1.12fr_0.88fr]">
        {/* Left: Bots & Discovery Table */}
        <article className="ss-panel p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2
                id="ai-readiness-title"
                className="flex items-center gap-2 font-display text-sm font-semibold text-[#edf0f9]"
              >
                <Globe className="h-4 w-4 text-[#83f0bd]" />
                AI Readiness
              </h2>
              <p className="mt-1 text-[11px] text-[#7e899f]">
                Vérifications de découvrabilité IA, robots.txt et données
                structurées.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {result.dawn_os2_structured_data ? (
                <span className="inline-flex items-center gap-1 rounded-[9px] border border-[#67c6ef]/25 bg-[#3179ff]/12 px-2.5 py-1 text-[10px] font-bold text-[#8fdce9]">
                  Dawn / OS 2.0 natif
                </span>
              ) : null}
              {aiScore !== null ? (
                <span className="inline-flex items-center gap-1 rounded-[10px] border border-[#56d6a8]/20 bg-[#2fa67e]/10 px-2.5 py-1 text-[10px] font-bold text-[#6de0b5]">
                  <Check className="h-3 w-3" />
                  Score {aiScore} %
                </span>
              ) : null}
            </div>
          </div>

          {unavailable ? (
            <div className="mt-4 rounded-[13px] border border-[var(--line)] bg-white/[0.02] p-4 text-xs text-[#8992aa]">
              Les signaux AI Readiness n&apos;ont pas pu être collectés lors de
              cet audit ({result.error ?? "source indisponible"}).
            </div>
          ) : (
            <div className="mt-4 overflow-hidden rounded-[13px] border border-[var(--line)]">
              {BOT_ORDER.map((bot) => {
                const status: AiBotAccessStatus =
                  result.robots_bots?.[bot] ?? "unknown";
                return (
                  <div
                    key={bot}
                    className="flex min-h-[43px] items-center gap-3 border-b border-[#a3afd3]/10 px-3.5 last:border-b-0"
                  >
                    <span className="flex-1 font-mono text-xs text-[#c9d0df]">
                      {bot}
                    </span>
                    <span className="text-[10px] text-[#76829a]">
                      {status === "allowed"
                        ? "Disponible"
                        : status === "disallowed"
                          ? "Restreint"
                          : "Par défaut"}
                    </span>
                    <span
                      className={`rounded-[7px] border px-2 py-0.5 font-mono text-[9px] font-bold tracking-wide ${BOT_TONES[status]}`}
                    >
                      {BOT_LABELS[status]}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </article>

        {/* Right: Technical Stats Stack */}
        {!unavailable ? (
          <div className="grid gap-3">
            <article className="ss-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#98a2b6]">
                  robots.txt &amp; /llms.txt
                </span>
                <div className="flex items-center gap-1.5">
                  <span className="rounded-[7px] border border-[#55cfa6]/20 bg-[#31a67e]/10 px-2 py-0.5 font-mono text-[10px] font-bold text-[#5fd2aa]">
                    robots {httpStatusLabel(result.robots_txt_status)}
                  </span>
                  <span
                    className={`rounded-[7px] border px-2 py-0.5 font-mono text-[10px] font-bold ${
                      result.llms_txt_status &&
                      result.llms_txt_status >= 200 &&
                      result.llms_txt_status < 300
                        ? "border-[#55cfa6]/20 bg-[#31a67e]/10 text-[#5fd2aa]"
                        : "border-[#ebbd74]/20 bg-[#a97a2a]/10 text-[#ebbd74]"
                    }`}
                  >
                    llms {httpStatusLabel(result.llms_txt_status)}
                  </span>
                </div>
              </div>
              <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                <span
                  className="block h-full rounded-full bg-gradient-to-r from-[#5de7ad] to-[#70d8ec]"
                  style={{ width: `${aiScore ?? 50}%` }}
                />
              </div>
              {result.llms_txt_remediation_hint ? (
                <p className="mt-2.5 text-[11px] leading-relaxed text-[#7e899f]">
                  {result.llms_txt_remediation_hint}
                </p>
              ) : null}
            </article>

            <article className="ss-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#98a2b6]">
                  Données structurées JSON-LD
                </span>
                <span className="font-display text-sm font-bold text-[#e7eaf3]">
                  {detectedTypes.length} / {STRUCTURED_DATA_TYPES.length}
                </span>
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {STRUCTURED_DATA_TYPES.map((schemaType) => {
                  const present = Boolean(result.structured_data?.[schemaType]);
                  return (
                    <span
                      key={schemaType}
                      className={`rounded-[7px] border px-2 py-1 font-mono text-[10px] ${
                        present
                          ? "border-[#55cfa6]/25 bg-[#31a67e]/10 text-[#6de0b5]"
                          : "border-[#a1adcf]/15 bg-white/[0.025] text-[#68728b]"
                      }`}
                    >
                      {schemaType}
                    </span>
                  );
                })}
              </div>
            </article>

            <article className="ss-panel p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#98a2b6]">
                  Temps de réponse mobile (TTFB)
                </span>
                <span className="font-display text-base font-bold tabular-nums text-[#e7eaf3]">
                  {result.mobile_ttfb_ms === null
                    ? "—"
                    : `${result.mobile_ttfb_ms} ms`}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] text-[#7e899f]">
                {result.mobile_ttfb_ms !== null && result.mobile_ttfb_ms <= 500
                  ? "Dans la plage recommandée pour une expérience d'achat fluide."
                  : "Temps mesuré lors du premier octet de la page boutique."}
              </p>
            </article>
          </div>
        ) : null}
      </div>

      {/* Collapsible Suggested Actions */}
      <article className="ss-panel p-5">
        <div className="flex items-center gap-2 font-display text-sm font-semibold text-[#eef5f1]">
          <Sparkles className="h-4 w-4 text-[#83f0bd]" />
          Actions suggérées (Guide Shopify)
        </div>
        <div className="mt-3 grid gap-2">
          {SHOPIFY_GUIDE.map((item) => (
            <details
              key={item.num}
              className="group rounded-[13px] border border-[#a8b4d7]/12 bg-white/[0.02] px-3.5 py-3"
            >
              <summary className="flex cursor-pointer list-none items-center gap-2.5 text-xs font-semibold text-[#cdd3e1]">
                <span className="grid h-5 w-5 shrink-0 place-items-center rounded-[7px] bg-[#45d6a0]/15 font-mono text-[10px] font-bold text-[#83f0bd]">
                  {item.num}
                </span>
                <span className="flex-1">{item.title}</span>
                <span className="grid h-4 w-4 place-items-center rounded border border-[var(--line)] text-[10px] text-[#8f99b0] group-open:hidden">
                  +
                </span>
                <span className="hidden h-4 w-4 place-items-center rounded border border-[var(--line)] text-[10px] text-[#8f99b0] group-open:grid">
                  −
                </span>
              </summary>
              <p className="pl-7 pt-2.5 text-[11px] leading-relaxed text-[#8791a9]">
                {item.body}
                <br />
                <code className="mt-1.5 inline-block rounded-[6px] border border-[#a8b4d7]/15 bg-black/25 px-2 py-0.5 font-mono text-[10px] text-[#b9c3d8]">
                  {item.chip}
                </code>
              </p>
            </details>
          ))}
        </div>
      </article>
    </section>
  );
}

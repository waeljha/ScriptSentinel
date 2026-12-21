"use client";

import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  CalendarClock,
  CheckCircle2,
  Code2,
  X,
} from "lucide-react";
import type {
  DeprecatedScriptTagAppItem,
  IncidentItem,
  PublicAuditReport,
  ScriptSnapshotItem,
} from "@/lib/types";
import { formatSha256Display, severityLabel } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

type ScriptFilter = "all" | "blocked" | "review" | "ok";

function scriptStatus(s: ScriptSnapshotItem): "blocked" | "review" | "ok" {
  if (s.is_broken || s.hash_changed) return "blocked";
  if (s.is_script_tag_2027) return "review";
  return "ok";
}

function faviconTone(name: string): string {
  const code = name.charCodeAt(0) % 4;
  if (code === 0) return "bg-[#45d6a0]/15 text-[#83f0bd] border-[#83f0bd]/25";
  if (code === 1) return "bg-[#38b4a3]/12 text-[#70d8ec] border-[#70d8ec]/25";
  if (code === 2) return "bg-[#c48632]/12 text-[#ecc07d] border-[#c48632]/25";
  return "bg-[#bde2d8]/10 text-[#b8d8cc] border-[#bde2d8]/20";
}

export function ScriptsInventoryPanel({
  report,
  thirdPartyScripts,
  deprecatedApps,
  totalDeprecatedFiles,
  visibleIncidents,
  searchQuery = "",
  onOpenActions,
}: {
  report: PublicAuditReport;
  thirdPartyScripts: ScriptSnapshotItem[];
  deprecatedApps: DeprecatedScriptTagAppItem[];
  totalDeprecatedFiles: number;
  visibleIncidents: IncidentItem[];
  searchQuery?: string;
  onOpenActions?: () => void;
}): React.ReactElement {
  const [filter, setFilter] = useState<ScriptFilter>("all");
  const [sortByName, setSortByName] = useState(false);
  const [selectedScript, setSelectedScript] =
    useState<ScriptSnapshotItem | null>(null);

  const counts = useMemo(() => {
    let blocked = 0;
    let review = 0;
    let ok = 0;
    for (const s of thirdPartyScripts) {
      const st = scriptStatus(s);
      if (st === "blocked") blocked++;
      else if (st === "review") review++;
      else ok++;
    }
    return { blocked, review, ok };
  }, [thirdPartyScripts]);

  const filteredScripts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = thirdPartyScripts.filter((s) => {
      if (filter !== "all" && scriptStatus(s) !== filter) return false;
      if (q) {
        const hay = `${s.app_name ?? ""} ${s.hostname} ${s.url}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortByName) {
        const nameA = a.app_name || a.hostname;
        const nameB = b.app_name || b.hostname;
        return nameA.localeCompare(nameB, "fr");
      }
      const order = { blocked: 0, review: 1, ok: 2 };
      return order[scriptStatus(a)] - order[scriptStatus(b)];
    });
  }, [thirdPartyScripts, filter, searchQuery, sortByName]);

  return (
    <div className="space-y-4">
      {/* Liquid Glass Interactive Third-Party Scripts Table */}
      <article className="ss-panel p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#eef5f1]">
              <Code2 className="h-4 w-4 text-[#83f0bd]" />
              Scripts &amp; applications tiers ({thirdPartyScripts.length})
            </h2>
            <p className="mt-1 text-[11px] text-[#7e899f]">
              Surveillance supply-chain SHA-256 contre les injections Magecart,
              scripts cassés (404/410) et ScriptTags 2027. Cliquez une ligne
              pour l&apos;inspecter.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setSortByName((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--line)] bg-white/[0.025] px-2.5 py-1.5 text-[10px] font-semibold text-[#99a2b7] hover:text-white"
          >
            <ArrowUpDown className="h-3 w-3" />
            {sortByName ? "Nom A–Z" : "Par impact"}
          </button>
        </div>

        <div
          className="ss-glass mt-4 inline-flex flex-wrap gap-1 rounded-[12px] p-1"
          role="group"
          aria-label="Filtrer les scripts"
        >
          {(
            [
              ["all", `Tous (${thirdPartyScripts.length})`],
              ["blocked", `Alertes (${counts.blocked})`],
              ["review", `Migration (${counts.review})`],
              ["ok", `Vérifiés (${counts.ok})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`min-h-[27px] rounded-[8px] px-2.5 text-[10px] font-semibold transition-colors ${
                filter === key
                  ? "bg-[#45d6a0]/20 text-[#e5fff1] shadow-[inset_0_1px_0_rgba(255,255,255,0.08)]"
                  : "text-[#859992] hover:text-[#eef5f1]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {filteredScripts.length === 0 ? (
          <p className="mt-4 rounded-[12px] border border-[var(--line)] bg-white/[0.02] p-4 text-xs text-[#7e899f]">
            Aucun script tiers ne correspond à ce filtre.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#a3afd3]/10 text-[9px] font-bold uppercase tracking-wider text-[#6f7991]">
                  <th className="px-2 py-2.5">Application / Domaine</th>
                  <th className="px-2 py-2.5">État</th>
                  <th className="hidden px-2 py-2.5 sm:table-cell">SHA-256</th>
                  <th className="px-2 py-2.5 text-right">HTTP / Viewport</th>
                </tr>
              </thead>
              <tbody>
                {filteredScripts.map((s) => {
                  const st = scriptStatus(s);
                  const displayName = s.app_name || s.hostname;
                  const shaInfo = formatSha256Display(s.sha256, s.size_bytes);
                  return (
                    <tr
                      key={s.id}
                      onClick={() => setSelectedScript(s)}
                      className="cursor-pointer border-b border-[#a3afd3]/8 transition-colors last:border-b-0 hover:bg-white/[0.03]"
                    >
                      <td className="px-2 py-2.5">
                        <div className="flex items-center gap-2.5">
                          <span
                            className={`grid h-6 w-6 shrink-0 place-items-center rounded-[8px] border text-[10px] font-bold ${faviconTone(displayName)}`}
                          >
                            {displayName.charAt(0).toUpperCase()}
                          </span>
                          <div className="min-w-0">
                            <div className="truncate text-xs font-semibold text-[#e1e4ee]">
                              {s.app_name
                                ? `${s.app_name} (${s.hostname})`
                                : s.hostname}
                            </div>
                            <div className="truncate text-[10px] text-[#707b93]">
                              {s.app_category || s.hostname}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-2 py-2.5 text-[11px] font-medium whitespace-nowrap">
                        {st === "blocked" ? (
                          <span className="inline-flex items-center gap-1.5 text-[#f28a9d]">
                            <span className="h-1.5 w-1.5 rounded-full bg-[#f0879a] shadow-[0_0_7px_rgba(240,135,154,0.6)]" />
                            {s.hash_changed ? "SHA-256 muté" : "Erreur / bloqué"}
                          </span>
                        ) : st === "review" ? (
                          <span className="inline-flex items-center gap-1.5 text-[#e9bd73]">
                            <span className="h-1.5 w-1.5 rounded-full bg-[#e7b967]" />
                            Migration 2027
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-[#61d3aa]">
                            <span className="h-1.5 w-1.5 rounded-full bg-[#61d3aa]" />
                            Vérifié
                          </span>
                        )}
                      </td>
                      <td className="hidden px-2 py-2.5 font-mono text-[10px] text-[#a5acc0] sm:table-cell">
                        {shaInfo.isEmptyPayload ? (
                          <span className="font-sans italic text-[#ebbd74]">
                            {shaInfo.label}
                          </span>
                        ) : (
                          shaInfo.label
                        )}
                      </td>
                      <td className="px-2 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <Badge tone={s.is_broken ? "danger" : "success"}>
                            {s.is_broken
                              ? `HTTP ${s.status_code ?? "ERR"}`
                              : (s.status_code ?? 200)}
                          </Badge>
                          <span className="text-[10px] uppercase text-[#768098]">
                            {s.viewport}
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </article>

      {/* March 1, 2027 Shopify Script Tags Inventory */}
      <article className="ss-panel p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#edf0f9]">
              <CalendarClock className="h-4 w-4 text-[#f3c575]" />
              Inventaire Shopify Script Tags — Échéance du 1er Mars 2027
            </h2>
            <p className="mt-1 text-[11px] text-[#7e899f]">
              Applications tierces injectées via <code>?shop=…myshopify.com</code>{" "}
              devant migrer vers Theme App Extensions ou Web Pixels avant le
              01/03/2027.
            </p>
          </div>
          <div className="flex flex-col items-end gap-1">
            <Badge tone={deprecatedApps.length > 0 ? "warning" : "success"}>
              {deprecatedApps.length} application(s) à migrer
            </Badge>
            {deprecatedApps.length > 0 ? (
              <span className="text-[10px] text-[#7e899f]">
                {totalDeprecatedFiles} fichier(s) JS associé(s)
              </span>
            ) : null}
          </div>
        </div>

        <div className="mt-4">
          {deprecatedApps.length === 0 ? (
            <div className="flex items-center gap-2.5 rounded-[14px] border border-[#56d6a8]/25 bg-[#2fa67e]/10 p-3.5 text-xs text-[#b5f2db]">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#59d6ac]" />
              <span>
                Aucun Script Tag tiers legacy (<code>?shop=…myshopify.com</code>)
                détecté. Votre boutique est conforme pour le 1er mars 2027.
              </span>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[#a3afd3]/10 text-[9px] font-bold uppercase tracking-wider text-[#6f7991]">
                    <th className="py-2.5 pr-3">Application identifiée</th>
                    <th className="px-3 py-2.5">Domaine CDN / Scripts</th>
                    <th className="px-3 py-2.5">Empreinte SHA-256</th>
                    <th className="py-2.5 pl-3">Action de migration 2027</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#a3afd3]/8 text-xs">
                  {deprecatedApps.map((app) => {
                    const shaInfo = formatSha256Display(app.sha256);
                    return (
                      <tr key={app.group_key} className="align-top">
                        <td className="py-3 pr-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-[#e1e4ee]">
                              {app.app_name || app.root_domain}
                            </span>
                            {app.scripts_count > 1 ? (
                              <Badge tone="neutral">
                                {app.scripts_count} fichiers JS
                              </Badge>
                            ) : null}
                          </div>
                          {app.app_category ? (
                            <div className="mt-0.5 text-[10px] text-[#768098]">
                              {app.app_category}
                            </div>
                          ) : null}
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-[#a5acc0]">
                          <div>
                            {app.hostnames.length > 0
                              ? app.hostnames.join(", ")
                              : app.root_domain}
                          </div>
                          <div className="text-[10px] text-[#707b93]">
                            {app.viewports.join(", ")}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] text-[#a5acc0]">
                          {shaInfo.isEmptyPayload ? (
                            <span className="font-sans italic text-[#ebbd74]">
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
                        <td className="py-3 pl-3 text-[11px] leading-relaxed text-[#a5acc0]">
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
        </div>
      </article>

      {/* Confirmed Incidents List */}
      <article className="ss-panel p-5">
        <div className="flex items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#edf0f9]">
            <AlertTriangle className="h-4 w-4 text-[#fb8294]" />
            Incidents &amp; Anomalies ({visibleIncidents.length})
          </h2>
          {report.duplicate_jquery_detected ? (
            <Badge tone="warning">Doublon jQuery</Badge>
          ) : (
            <Badge tone="neutral">jQuery propre</Badge>
          )}
        </div>

        <div className="mt-3.5 space-y-2.5">
          {visibleIncidents.length === 0 ? (
            <p className="text-xs text-[#7e899f]">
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
                  className="rounded-[14px] border border-[var(--line)] bg-white/[0.02] p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Badge tone={sev.tone}>{sev.label}</Badge>
                    {inc.viewport ? (
                      <span className="font-mono text-[10px] uppercase text-[#768098]">
                        {inc.viewport}
                      </span>
                    ) : null}
                  </div>
                  <div className="mt-2 text-xs font-semibold text-[#edf0f9]">
                    {inc.title}
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-[#8791a9]">
                    {inc.description}
                  </p>
                  {inc.incident_type === "broken_third_party_script" &&
                  evidenceScripts.length > 0 ? (
                    <ul className="mt-2 max-w-full space-y-1 overflow-hidden rounded-[10px] border border-[var(--line)] bg-[#060913]/85 p-2.5 font-mono text-[10px] text-[#b9c3d8]">
                      {evidenceScripts
                        .filter((item) => Boolean(item.url))
                        .map((item, idx) => (
                          <li
                            key={`${item.url}-${idx}`}
                            className="flex min-w-0 flex-wrap items-center justify-between gap-2"
                          >
                            <span
                              title={item.url}
                              className="min-w-0 flex-1 truncate"
                            >
                              {item.url}
                            </span>
                            <span className="shrink-0 text-[#f38d9e]">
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
        </div>
      </article>

      {/* Script Detail Modal Dialog */}
      {selectedScript ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="script-detail-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedScript(null);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#04050a]/70 p-4 backdrop-blur-md"
        >
          <div className="w-[min(480px,100%)] rounded-[20px] border border-[#bde2d8]/20 bg-[#0d1616]/95 p-6 shadow-[0_25px_90px_rgba(0,0,0,0.65)] backdrop-blur-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3
                  id="script-detail-title"
                  className="font-display text-base font-bold text-[#f0f2f9]"
                >
                  {selectedScript.app_name || selectedScript.hostname}
                </h3>
                <div className="mt-1 font-mono text-[11px] text-[#8b95ab]">
                  {selectedScript.hostname}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedScript(null)}
                aria-label="Fermer"
                className="grid h-8 w-8 place-items-center rounded-[10px] border border-[var(--line)] bg-white/[0.03] text-[#9aa4ba] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="my-4 grid grid-cols-3 gap-2">
              <div className="rounded-[12px] border border-[var(--line)] bg-white/[0.02] p-2.5">
                <span className="block text-[9px] uppercase text-[#78839a]">
                  HTTP
                </span>
                <strong className="mt-1 block font-display text-sm text-[#e2e6f1]">
                  {selectedScript.status_code ?? "ERR"}
                </strong>
              </div>
              <div className="rounded-[12px] border border-[var(--line)] bg-white/[0.02] p-2.5">
                <span className="block text-[9px] uppercase text-[#78839a]">
                  Taille
                </span>
                <strong className="mt-1 block font-display text-sm text-[#e2e6f1]">
                  {selectedScript.size_bytes > 0
                    ? `${Math.round(selectedScript.size_bytes / 1024)} Ko`
                    : "0 o"}
                </strong>
              </div>
              <div className="rounded-[12px] border border-[var(--line)] bg-white/[0.02] p-2.5">
                <span className="block text-[9px] uppercase text-[#78839a]">
                  Terminal
                </span>
                <strong className="mt-1 block font-display text-sm capitalize text-[#e2e6f1]">
                  {selectedScript.viewport}
                </strong>
              </div>
            </div>

            <div className="space-y-2 text-xs text-[#9aa4b9]">
              <div>
                <span className="font-semibold text-[#d3d8e7]">URL : </span>
                <code className="break-all font-mono text-[10px] text-[#8fdce9]">
                  {selectedScript.url}
                </code>
              </div>
              <div>
                <span className="font-semibold text-[#d3d8e7]">SHA-256 : </span>
                <code className="break-all font-mono text-[10px]">
                  {formatSha256Display(
                    selectedScript.sha256,
                    selectedScript.size_bytes
                  ).label}
                </code>
              </div>
              {selectedScript.migration_hint ? (
                <p className="rounded-[11px] border border-[#ebbd74]/25 bg-[#a97a2a]/10 p-3 text-[11px] text-[#f3c575]">
                  {selectedScript.migration_hint}
                </p>
              ) : null}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setSelectedScript(null)}
                className="ss-glass inline-flex h-9 items-center rounded-[11px] px-4 text-xs font-semibold text-[#c9cfe0]"
              >
                Fermer
              </button>
              {onOpenActions ? (
                <button
                  type="button"
                  onClick={() => {
                    setSelectedScript(null);
                    onOpenActions();
                  }}
                  className="ss-glass ss-btn-primary inline-flex h-9 items-center rounded-[11px] px-4 text-xs font-bold"
                >
                  Voir les actions
                </button>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

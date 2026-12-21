"use client";

import React, { useState } from "react";
import { Filter, Search, ShieldAlert } from "lucide-react";
import type { CspTriageStatus, CspViolationGroup } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const STATUS_META: Record<
  CspTriageStatus,
  { label: string; tone: "danger" | "warning" | "info" | "success" | "neutral" }
> = {
  new: { label: "Nouveau", tone: "danger" },
  investigating: { label: "En cours", tone: "warning" },
  expected: { label: "Attendu", tone: "info" },
  resolved: { label: "Résolu", tone: "success" },
  ignored: { label: "Ignoré", tone: "neutral" },
};

const ALL_STATUSES: Array<{ value: CspTriageStatus | "all"; label: string }> = [
  { value: "all", label: "Tous" },
  { value: "new", label: "Nouveau" },
  { value: "investigating", label: "En cours" },
  { value: "expected", label: "Attendu" },
  { value: "resolved", label: "Résolu" },
  { value: "ignored", label: "Ignoré" },
];

export function CspViolationsTable({
  groups,
  total,
  directives,
  groupingRule,
  statusFilter,
  directiveFilter,
  dispositionFilter,
  searchQuery,
  onStatusFilterChange,
  onDirectiveFilterChange,
  onDispositionFilterChange,
  onSearchQueryChange,
  onUpdateTriage,
}: {
  groups: CspViolationGroup[];
  total: number;
  directives: string[];
  groupingRule: string;
  statusFilter: CspTriageStatus | "all";
  directiveFilter: string;
  dispositionFilter: string;
  searchQuery: string;
  onStatusFilterChange: (next: CspTriageStatus | "all") => void;
  onDirectiveFilterChange: (next: string) => void;
  onDispositionFilterChange: (next: string) => void;
  onSearchQueryChange: (next: string) => void;
  onUpdateTriage: (
    groupId: string,
    payload: { status?: CspTriageStatus; triage_notes?: string }
  ) => Promise<void>;
}): React.ReactElement {
  const [editingNotesId, setEditingNotesId] = useState<string | null>(null);
  const [notesDraft, setNotesDraft] = useState("");
  const [savingId, setSavingId] = useState<string | null>(null);

  async function handleStatusChange(
    groupId: string,
    nextStatus: CspTriageStatus
  ): Promise<void> {
    setSavingId(groupId);
    try {
      await onUpdateTriage(groupId, { status: nextStatus });
    } finally {
      setSavingId(null);
    }
  }

  async function handleSaveNotes(groupId: string): Promise<void> {
    setSavingId(groupId);
    try {
      await onUpdateTriage(groupId, { triage_notes: notesDraft });
      setEditingNotesId(null);
    } finally {
      setSavingId(null);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldAlert className="h-4 w-4 text-[#83f0bd]" />
              Violations CSP regroupées ({total})
            </CardTitle>
            <CardDescription className="mt-1">
              Règle de regroupement stable :{" "}
              <span className="text-[#c9d0df]">{groupingRule}</span>. Si un
              groupe <strong>Résolu</strong> réapparaît, il repasse
              automatiquement en <strong>Nouveau</strong> (régression).
            </CardDescription>
          </div>
        </div>

        {/* Filters */}
        <div className="mt-3 flex flex-col gap-2.5 pt-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="ss-glass inline-flex flex-wrap gap-1 rounded-[11px] p-1">
              {ALL_STATUSES.map((st) => (
                <button
                  key={st.value}
                  type="button"
                  onClick={() => onStatusFilterChange(st.value)}
                  className={`rounded-[8px] px-2.5 py-1 text-[10px] font-semibold transition-all ${
                    statusFilter === st.value
                      ? "bg-[#45d6a0]/20 text-[#d5ffea]"
                      : "text-[#818ba2] hover:text-white"
                  }`}
                >
                  {st.label}
                </button>
              ))}
            </div>

            <div className="flex flex-1 flex-wrap items-center gap-2 sm:justify-end">
              <label className="flex items-center gap-1.5 rounded-[11px] border border-[var(--line)] bg-white/[0.025] px-2.5 py-1.5 text-[11px] text-[#c9d0df]">
                <Filter className="h-3 w-3 text-[#83f0bd]" />
                <span className="sr-only">Filtrer par directive</span>
                <select
                  aria-label="Filtrer par directive"
                  value={directiveFilter}
                  onChange={(e) => onDirectiveFilterChange(e.target.value)}
                  className="bg-transparent text-xs text-[#edf0f9] focus:outline-none"
                >
                  <option value="" className="bg-[#0e1717]">
                    Toutes les directives
                  </option>
                  {directives.map((dir) => (
                    <option key={dir} value={dir} className="bg-[#0e1717]">
                      {dir}
                    </option>
                  ))}
                </select>
              </label>

              <select
                aria-label="Filtrer par mode"
                value={dispositionFilter}
                onChange={(e) => onDispositionFilterChange(e.target.value)}
                className="rounded-[11px] border border-[var(--line)] bg-[#0b1514] px-2.5 py-1.5 text-xs text-[#edf0f9] focus:outline-none"
              >
                <option value="">Tous les modes</option>
                <option value="enforce">enforce (bloqué)</option>
                <option value="report">report (Report-Only)</option>
              </select>

              <div className="relative min-w-[200px] flex-1 sm:max-w-[260px]">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#6f7991]" />
                <Input
                  aria-label="Rechercher une ressource ou directive"
                  placeholder="Ressource, domaine, page…"
                  value={searchQuery}
                  onChange={(e) => onSearchQueryChange(e.target.value)}
                  className="pl-8 text-xs"
                />
              </div>
            </div>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-2.5">
        {groups.length === 0 ? (
          <div className="rounded-[14px] border border-[var(--line)] bg-white/[0.015] p-6 text-center text-xs text-[#8992aa]">
            Aucune violation CSP enregistrée pour ces filtres. Copiez
            l&apos;URL du collecteur dans l&apos;onglet{" "}
            <strong>Collecteur &amp; Déploiement</strong> pour recevoir vos
            premiers rapports.
          </div>
        ) : (
          groups.map((grp) => {
            const meta = STATUS_META[grp.status] ?? STATUS_META.new;
            const isEditing = editingNotesId === grp.id;
            return (
              <div
                key={grp.id}
                className="rounded-[14px] border border-[var(--line)] bg-white/[0.02] p-3.5 transition-colors hover:border-[var(--line-hi)]"
              >
                <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-start">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={meta.tone}>{meta.label}</Badge>
                      <Badge
                        tone={
                          grp.disposition === "enforce" ? "warning" : "info"
                        }
                      >
                        {grp.disposition === "enforce"
                          ? "Bloqué (enforce)"
                          : "Report-Only"}
                      </Badge>
                      <span className="rounded-[7px] bg-[#16362c] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#83f0bd]">
                        {grp.effective_directive}
                      </span>
                      <span className="font-mono text-[11px] font-bold text-[#f3f4fa]">
                        {grp.occurrences_count.toLocaleString("fr-FR")}×
                      </span>
                      <span className="text-[10px] text-[#7e899f]">
                        via {grp.sample_report_format}
                      </span>
                    </div>

                    <div className="break-all font-mono text-xs font-semibold text-[#eef5f1]">
                      {grp.blocked_resource}
                    </div>

                    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[#8992aa]">
                      <span>
                        1re obs. :{" "}
                        <strong className="text-[#c9d0df]">
                          {formatDateTime(grp.first_seen_at)}
                        </strong>
                      </span>
                      <span>
                        Dernière obs. :{" "}
                        <strong className="text-[#c9d0df]">
                          {formatDateTime(grp.last_seen_at)}
                        </strong>
                      </span>
                      {grp.sample_document_path ? (
                        <span>
                          Page ex. :{" "}
                          <code className="text-[#a5e8cc]">
                            {grp.document_host
                              ? `${grp.document_host}${grp.sample_document_path}`
                              : grp.sample_document_path}
                          </code>
                        </span>
                      ) : null}
                      {grp.sample_source_file ? (
                        <span>
                          Source :{" "}
                          <code className="text-[#c9d0df]">
                            {grp.sample_source_file}
                            {grp.sample_line_number !== null
                              ? `:${grp.sample_line_number}`
                              : ""}
                          </code>
                        </span>
                      ) : null}
                    </div>

                    {grp.sample_script_snippet ? (
                      <div className="rounded-[8px] border border-[var(--line)] bg-[#06120f]/75 px-2.5 py-1.5 font-mono text-[10px] text-[#9eb5ac]">
                        Extrait (assaini) : {grp.sample_script_snippet}
                      </div>
                    ) : null}

                    {grp.last_alert_reason ? (
                      <div className="text-[10px] text-[#83dff0]">
                        Dernière alerte : {grp.last_alert_reason}
                        {grp.last_alerted_at
                          ? ` (${formatDateTime(grp.last_alerted_at)})`
                          : ""}
                      </div>
                    ) : null}

                    {grp.triage_notes && !isEditing ? (
                      <div className="text-[11px] italic text-[#a5acc0]">
                        Note : {grp.triage_notes}
                      </div>
                    ) : null}

                    {isEditing ? (
                      <div className="flex flex-col gap-2 pt-1 sm:flex-row">
                        <Input
                          value={notesDraft}
                          onChange={(e) => setNotesDraft(e.target.value)}
                          placeholder="Ex: CDN analytics autorisé dans PR #412"
                          className="text-xs"
                        />
                        <div className="flex gap-1.5">
                          <Button
                            type="button"
                            size="sm"
                            variant="primary"
                            disabled={savingId === grp.id}
                            onClick={() => void handleSaveNotes(grp.id)}
                          >
                            Enregistrer
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => setEditingNotesId(null)}
                          >
                            Annuler
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <select
                      aria-label={`Statut de triage pour ${grp.effective_directive}`}
                      value={grp.status}
                      disabled={savingId === grp.id}
                      onChange={(e) =>
                        void handleStatusChange(
                          grp.id,
                          e.target.value as CspTriageStatus
                        )
                      }
                      className="rounded-[10px] border border-[var(--line)] bg-[#0b1514] px-2.5 py-1.5 text-xs font-semibold text-[#eef5f1] focus:border-[#83f0bd]/40 focus:outline-none"
                    >
                      <option value="new">Nouveau</option>
                      <option value="investigating">En cours</option>
                      <option value="expected">Attendu (silencieux)</option>
                      <option value="resolved">Résolu</option>
                      <option value="ignored">Ignoré (silencieux)</option>
                    </select>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setEditingNotesId(grp.id);
                        setNotesDraft(grp.triage_notes ?? "");
                      }}
                    >
                      Note
                    </Button>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}

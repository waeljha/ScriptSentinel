"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  GitPullRequest,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import type { CspPatchSuggestion } from "@/lib/types";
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

export function CspPatchPanel({
  patch,
  fetchingLive,
  onFetchLiveHeaders,
  onOpenInPrCheck,
}: {
  patch: CspPatchSuggestion;
  fetchingLive: boolean;
  onFetchLiveHeaders: () => Promise<void>;
  onOpenInPrCheck: (basePolicy: string, headPolicy: string) => void;
}): React.ReactElement {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function copyText(id: string, text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  const modeTone =
    patch.observed_mode === "enforce"
      ? "success"
      : patch.observed_mode === "report-only"
        ? "info"
        : "warning";

  const verdictTone =
    patch.analysis?.verdict === "fail"
      ? "danger"
      : patch.analysis?.verdict === "warn"
        ? "warning"
        : "success";

  return (
    <div className="space-y-4">
      {/* Live Production CSP Header Card */}
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <CardTitle className="flex items-center gap-2 text-sm">
                <ShieldCheck className="h-4 w-4 text-[#83f0bd]" />
                Politique CSP observée en production ({patch.domain})
              </CardTitle>
              <CardDescription>
                Capturée automatiquement lors des runs Playwright ou à la
                demande via sonde HTTPS Anti-SSRF (nonces masqués avant
                stockage).
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={modeTone}>
                {patch.observed_mode === "enforce"
                  ? "Enforce actif"
                  : patch.observed_mode === "report-only"
                    ? "Report-Only actif"
                    : "Aucun en-tête CSP détecté"}
              </Badge>
              <Button
                type="button"
                size="sm"
                variant="primary"
                disabled={fetchingLive}
                onClick={() => void onFetchLiveHeaders()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {fetchingLive
                  ? "Capture en cours…"
                  : "Capturer les en-têtes en prod"}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="text-[11px] text-[#8992aa]">
            Dernière capture :{" "}
            <strong className="text-[#dce8e1]">
              {patch.captured_at
                ? formatDateTime(patch.captured_at)
                : "Aucune capture effectuée"}
            </strong>
          </div>

          {patch.enforce_header ? (
            <div>
              <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#83f0bd]">
                Content-Security-Policy
              </div>
              <pre className="overflow-x-auto rounded-[11px] border border-[var(--line)] bg-[#06120f]/80 p-3 font-mono text-[11px] text-[#d4eee4]">
                <code>{patch.enforce_header}</code>
              </pre>
            </div>
          ) : null}

          {patch.report_only_header ? (
            <div>
              <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#70d8ec]">
                Content-Security-Policy-Report-Only
              </div>
              <pre className="overflow-x-auto rounded-[11px] border border-[var(--line)] bg-[#06120f]/80 p-3 font-mono text-[11px] text-[#c7eef7]">
                <code>{patch.report_only_header}</code>
              </pre>
            </div>
          ) : null}

          {patch.reporting_endpoints ? (
            <div>
              <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
                Reporting-Endpoints / Report-To
              </div>
              <code className="block overflow-x-auto rounded-[11px] border border-[var(--line)] bg-[#06120f]/80 px-3 py-2 font-mono text-[11px] text-[#c9d0df]">
                {patch.reporting_endpoints}
              </code>
            </div>
          ) : null}

          {!patch.enforce_header && !patch.report_only_header ? (
            <p className="rounded-[12px] border border-[var(--line)] bg-white/[0.02] p-3 text-xs text-[#91a29c]">
              Aucun en-tête CSP n&apos;a encore été capturé pour{" "}
              <strong>{patch.domain}</strong>. Cliquez sur{" "}
              <strong>« Capturer les en-têtes en prod »</strong> ou lancez un
              audit synthétique. En l&apos;absence de politique existante, le
              patch ci-dessous propose une base minimale sûre en mode{" "}
              <code>Report-Only</code>.
            </p>
          ) : null}
        </CardContent>
      </Card>

      {/* Cross-reference KPI strip */}
      <div className="grid gap-3 sm:grid-cols-4">
        <div className="ss-panel p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Groupes actifs croisés
          </div>
          <div className="mt-1.5 font-display text-xl font-bold text-[#f1f3fa]">
            {patch.active_violations_considered}
          </div>
        </div>
        <div className="ss-panel p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Ajouts minimaux sûrs
          </div>
          <div className="mt-1.5 font-display text-xl font-bold text-[#83f0bd]">
            {patch.proposed_additions.length}
          </div>
        </div>
        <div className="ss-panel p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Déjà couverts en prod
          </div>
          <div className="mt-1.5 font-display text-xl font-bold text-[#70d8ec]">
            {patch.already_covered_count}
          </div>
        </div>
        <div className="ss-panel p-3.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Actions manuelles
          </div>
          <div className="mt-1.5 font-display text-xl font-bold text-[#f3c575]">
            {patch.manual_actions.length}
          </div>
        </div>
      </div>

      {/* Minimal PR Patch Proposal */}
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Wrench className="h-4 w-4 text-[#83f0bd]" />
                Patch CSP minimal prêt pour Pull Request
              </CardTitle>
              <CardDescription>
                N&apos;ajoute jamais <code>*</code>,{" "}
                <code>&apos;unsafe-inline&apos;</code>,{" "}
                <code>&apos;unsafe-eval&apos;</code> ni <code>http://</code>{" "}
                automatiquement.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {patch.analysis ? (
                <Badge tone={verdictTone}>
                  Diff : {patch.analysis.verdict.toUpperCase()}
                </Badge>
              ) : null}
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void copyText("pr-md", patch.pr_markdown)}
              >
                {copiedId === "pr-md" ? (
                  <Check className="h-3.5 w-3.5 text-[#83f0bd]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedId === "pr-md"
                  ? "Copié"
                  : "Copier le patch PR (Markdown)"}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="primary"
                onClick={() =>
                  onOpenInPrCheck(patch.base_policy, patch.suggested_policy)
                }
              >
                <GitPullRequest className="h-3.5 w-3.5" />
                Vérifier dans GitHub PR Check
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <div className="mb-1.5 flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-[#8992aa]">
              <span>Diff d&apos;en-tête proposé</span>
              <button
                type="button"
                onClick={() =>
                  void copyText("suggested-policy", patch.suggested_policy)
                }
                className="font-mono text-[10px] text-[#83f0bd] hover:underline"
              >
                {copiedId === "suggested-policy"
                  ? "Politique copiée"
                  : "Copier la politique complète"}
              </button>
            </div>
            <pre className="overflow-x-auto rounded-[13px] border border-[var(--line)] bg-[#06120f]/85 p-3.5 font-mono text-[11px] leading-relaxed text-[#d4eee4]">
              <code>{patch.unified_diff}</code>
            </pre>
          </div>

          {patch.proposed_additions.length > 0 ? (
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[#eef5f1]">
                Origines minimales ajoutées ({patch.proposed_additions.length})
              </div>
              {patch.proposed_additions.map((item) => (
                <div
                  key={`${item.directive}-${item.source_to_add}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-[11px] border border-[#56d6a8]/20 bg-[#2fa67e]/10 px-3 py-2 text-xs"
                >
                  <div>
                    <code className="font-semibold text-[#83f0bd]">
                      {item.directive}
                    </code>{" "}
                    ←{" "}
                    <code className="text-[#eef5f1]">{item.source_to_add}</code>
                    <div className="mt-0.5 text-[11px] text-[#a5c9ba]">
                      {item.reason}
                    </div>
                  </div>
                  <Badge tone="success">{item.occurrences_count}×</Badge>
                </div>
              ))}
            </div>
          ) : null}

          {patch.manual_actions.length > 0 ? (
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-[#f3c575]">
                <AlertTriangle className="h-3.5 w-3.5" />
                Actions manuelles requises ({patch.manual_actions.length})
              </div>
              {patch.manual_actions.map((item) => (
                <div
                  key={`${item.violation_group_id}-${item.blocked_resource}`}
                  className="rounded-[11px] border border-[#f3c575]/25 bg-[#a97a2a]/10 px-3 py-2 text-xs text-[#f6e3ba]"
                >
                  <div className="font-mono font-semibold">
                    {item.directive} — {item.blocked_resource} (
                    {item.occurrences_count}×)
                  </div>
                  <p className="mt-0.5 text-[11px] opacity-90">
                    {item.recommendation}
                  </p>
                </div>
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

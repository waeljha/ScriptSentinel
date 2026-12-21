"use client";

import React from "react";
import { Eye, Info } from "lucide-react";
import type { CspCoverageDetail } from "@/lib/types";
import { formatDateTime, statusLabel } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function CspCoverageCard({
  coverage,
}: {
  coverage: CspCoverageDetail;
}): React.ReactElement {
  const { summary, pages } = coverage;
  const scanBadge = statusLabel(summary.last_synthetic_scan_status);

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-[14px] border border-[#70d8ec]/30 bg-[#184b58]/18 p-4 text-xs text-[#c7eef7]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#70d8ec]" />
        <div>
          <div className="font-semibold">
            Portée réelle de l&apos;observation CSP (non exhaustive)
          </div>
          <p className="mt-0.5 text-[11px] opacity-90">
            {summary.coverage_disclaimer}
          </p>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            URLs observées (CSP)
          </div>
          <div className="mt-2 font-display text-2xl font-bold text-[#f1f3fa]">
            {summary.observed_pages_count}
          </div>
          <div className="mt-1 text-[11px] text-[#7e899f]">
            Chemins distincts ayant émis au moins un rapport
          </div>
        </div>

        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Dernier rapport CSP reçu
          </div>
          <div className="mt-2 text-sm font-semibold text-[#f1f3fa]">
            {summary.last_csp_report_at
              ? formatDateTime(summary.last_csp_report_at)
              : "Aucun rapport reçu"}
          </div>
          <div className="mt-1 text-[11px] text-[#7e899f]">
            {summary.csp_reports_total.toLocaleString("fr-FR")} rapport(s)
            normalisé(s)
          </div>
        </div>

        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Dernier scan synthétique
          </div>
          <div className="mt-2 flex items-center gap-2">
            <Badge tone={scanBadge.tone}>{scanBadge.label}</Badge>
          </div>
          <div className="mt-1.5 text-[11px] text-[#7e899f]">
            {summary.last_synthetic_scan_at
              ? formatDateTime(summary.last_synthetic_scan_at)
              : "Aucun scan exécuté"}
          </div>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <Eye className="h-4 w-4 text-[#83f0bd]" />
            Pages observées ({pages.length})
          </CardTitle>
          <CardDescription>
            Paramètres d&apos;URL (<code>?query</code>) et fragments retirés
            avant enregistrement.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {pages.length === 0 ? (
            <p className="text-xs text-[#7e899f]">
              Aucune page n&apos;a encore transmis de rapport CSP pour ce
              projet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#a3afd3]/10 text-[9px] font-bold uppercase tracking-wider text-[#6f7991]">
                    <th className="py-2 pr-3">URL normalisée</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2">Violations</th>
                    <th className="py-2 pl-3 text-right">
                      Dernière observation
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#a3afd3]/8">
                  {pages.map((page) => (
                    <tr key={page.id}>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-[#eef5f1]">
                        {page.normalized_url}
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone="neutral">{page.source}</Badge>
                      </td>
                      <td className="px-3 py-2.5 font-semibold text-[#c9d0df]">
                        {page.violation_count}
                      </td>
                      <td className="py-2.5 pl-3 text-right text-[#8992aa]">
                        {formatDateTime(page.last_seen_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

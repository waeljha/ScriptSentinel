"use client";

import React, { Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowRight, Sparkles } from "lucide-react";
import { AuditReportView } from "@/components/audit-report-view";
import { useWorkspace } from "@/components/shell/workspace-context";
import {
  DEMO_STORES,
  STATIC_DEMO_REPORTS,
  resolveDemoStore,
} from "@/lib/demo-reports";

function StaticDemoReportInner(): React.ReactElement {
  const searchParams = useSearchParams();
  const router = useRouter();
  const { openNewAuditModal } = useWorkspace();

  const activeDomain = resolveDemoStore(searchParams.get("store"));
  const report = STATIC_DEMO_REPORTS[activeDomain];

  return (
    <div className="space-y-5">
      <div className="ss-alert-panel flex flex-col justify-between gap-4 border-[#83f0bd]/30 p-4 sm:flex-row sm:items-center">
        <div>
          <div className="flex items-center gap-2 text-xs font-bold text-[#83f0bd]">
            <Sparkles className="h-4 w-4" />
            Rapport de démonstration pré-calculé · 0 essai consommé
          </div>
          <p className="mt-1 text-xs text-[#b8c7c0]">
            Cet exemple illustre un audit ScriptSentinel complet sans utiliser
            votre essai gratuit. Changez de boutique exemple ou analysez la
            vôtre en conditions réelles.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            {DEMO_STORES.map((item) => (
              <button
                key={item.domain}
                type="button"
                onClick={() =>
                  router.push(`/audit/demo?store=${encodeURIComponent(item.domain)}`)
                }
                className={`rounded-[10px] border px-3 py-1.5 text-xs font-semibold transition-colors ${
                  activeDomain === item.domain
                    ? "border-[#83f0bd]/45 bg-[#2fa67e]/20 text-[#e5fff1]"
                    : "border-[#bde2d8]/15 bg-white/[0.03] text-[#9bb0a7] hover:text-white"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
        <button
          type="button"
          onClick={() => openNewAuditModal()}
          className="ss-glass ss-btn-primary inline-flex min-h-[42px] shrink-0 items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold"
        >
          <span>Auditer ma boutique gratuitement</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>

      <AuditReportView token={`demo-${activeDomain}`} initialReport={report} />
    </div>
  );
}

export default function DemoAuditPage(): React.ReactElement {
  return (
    <Suspense
      fallback={
        <div className="py-12 text-center text-xs text-[#9bb0a7]">
          Chargement du rapport de démonstration…
        </div>
      }
    >
      <StaticDemoReportInner />
    </Suspense>
  );
}

"use client";

import React from "react";
import Link from "next/link";
import { ArrowRight, Clock, Globe } from "lucide-react";
import { useRecentAudits } from "@/lib/recent-audits";
import { formatDateTime, statusLabel } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

export function RecentAuditsStrip(): React.ReactElement | null {
  const recent = useRecentAudits();
  if (recent.length === 0) return null;

  return (
    <section className="ss-panel p-5 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-[#eef5f1]">
            <Clock className="h-4 w-4 text-[#83f0bd]" />
            Rapports récents sur cet appareil
          </h2>
          <p className="mt-1 text-xs text-[#7e899f]">
            Rouvre instantanément un audit réel exécuté par le bot Playwright.
          </p>
        </div>
        <span className="rounded-[9px] border border-[#83f0bd]/25 bg-[#2fa67e]/12 px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-[#83f0bd]">
          {recent.length} audit{recent.length > 1 ? "s" : ""}
        </span>
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {recent.slice(0, 6).map((item) => {
          const st = statusLabel(item.status);
          return (
            <Link
              key={item.token}
              href={`/audit/${encodeURIComponent(item.token)}`}
              className="group rounded-[16px] border border-[#bde2d8]/12 bg-[linear-gradient(145deg,rgba(19,31,29,0.75),rgba(10,17,18,0.8))] p-4 transition-all hover:-translate-y-0.5 hover:border-[#83f0bd]/35"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 truncate font-display text-xs font-semibold text-[#e7edf9]">
                  <Globe className="h-3.5 w-3.5 shrink-0 text-[#83f0bd]" />
                  {item.domain}
                </span>
                <Badge tone={st.tone}>{st.label}</Badge>
              </div>
              <div className="mt-3 flex items-baseline justify-between">
                <div className="font-display text-2xl font-bold tracking-tight text-[#e8eef9]">
                  {item.score}
                  <span className="ml-1 text-[10px] font-medium text-[#718099]">
                    / 100
                  </span>
                </div>
                <span className="text-[10px] text-[#7f8ba3]">
                  {formatDateTime(item.updatedAt)}
                </span>
              </div>
              <div className="mt-3 inline-flex items-center gap-1.5 text-[11px] font-bold text-[#83f0bd] group-hover:text-white">
                Ouvrir le rapport <ArrowRight className="h-3 w-3" />
              </div>
            </Link>
          );
        })}
      </div>
    </section>
  );
}

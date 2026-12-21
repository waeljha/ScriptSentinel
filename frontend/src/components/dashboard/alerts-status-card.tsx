"use client";

import React from "react";
import { Bell, Mail, MessageSquare } from "lucide-react";
import type { IncidentItem, StoreItem, TenantProfile } from "@/lib/types";
import { extractHostname, formatDateTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export function AlertsStatusCard({
  tenant,
  selectedStore,
  incidents,
}: {
  tenant: TenantProfile | null;
  selectedStore: StoreItem | null;
  incidents: IncidentItem[];
}): React.ReactElement {
  const effectiveEmail =
    selectedStore?.alert_email || tenant?.alert_email || tenant?.email || null;
  const effectiveSlack =
    selectedStore?.slack_webhook_url || tenant?.slack_webhook_url || null;
  const slackHost = effectiveSlack ? extractHostname(effectiveSlack) : null;
  const resendEnabled = tenant?.resend_enabled ?? Boolean(effectiveEmail);

  const lastAlertSentAt =
    incidents.find((inc) => inc.alert_sent_at)?.alert_sent_at ?? null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <Bell className="h-4 w-4 text-[#83f0bd]" />
          Canaux d&apos;alerte (Resend &amp; Slack)
        </CardTitle>
        <CardDescription>
          Alertes envoyées uniquement sur incident confirmé (0 bruit sur run
          normal ou protection anti-bot).
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2.5">
        <div className="flex items-center justify-between gap-3 rounded-[13px] border border-[var(--line)] bg-white/[0.025] px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="grid h-8 w-8 shrink-0 place-items-center rounded-[10px] border border-[#70d8ec]/22 bg-[#228599]/15 text-[#70d8ec]">
              <Mail className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[#edf0f9]">
                Email Resend
              </div>
              <div className="truncate text-[11px] text-[#7e899f]">
                {effectiveEmail ?? "Aucun destinataire"}
              </div>
            </div>
          </div>
          <Badge tone={resendEnabled && effectiveEmail ? "success" : "neutral"}>
            {resendEnabled && effectiveEmail ? "Actif" : "Non configuré"}
          </Badge>
        </div>

        <div className="flex items-center justify-between gap-3 rounded-[13px] border border-[var(--line)] bg-white/[0.025] px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="grid h-8 w-8 shrink-0 place-items-center rounded-[10px] border border-[#83f0bd]/22 bg-[#45d6a0]/12 text-[#83f0bd]">
              <MessageSquare className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[#edf0f9]">
                Webhook Slack
              </div>
              <div className="truncate text-[11px] text-[#7e899f]">
                {slackHost ? `HTTPS • ${slackHost}` : "Aucun webhook défini"}
              </div>
            </div>
          </div>
          <Badge tone={effectiveSlack ? "success" : "neutral"}>
            {effectiveSlack ? "Connecté" : "Optionnel"}
          </Badge>
        </div>

        <div className="flex items-center justify-between pt-1 text-[11px] text-[#7e899f]">
          <span>Dernière alerte expédiée</span>
          <span className="font-mono text-[#c9d0df]">
            {lastAlertSentAt ? formatDateTime(lastAlertSentAt) : "Aucune"}
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

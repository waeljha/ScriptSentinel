"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Bell,
  Mail,
  MessageSquare,
  Plus,
  Send,
  Trash2,
  Webhook,
} from "lucide-react";
import {
  createAlertDestination,
  deleteAlertDestination,
  listAlertDestinations,
  testAlertDestination,
} from "@/lib/api";
import type {
  AlertChannelType,
  AlertDestinationItem,
  IncidentItem,
  StoreItem,
  TenantProfile,
} from "@/lib/types";
import { extractHostname, formatDateTime } from "@/lib/utils";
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

const CHANNEL_LABELS: Record<AlertChannelType, string> = {
  slack: "Slack",
  teams: "Microsoft Teams",
  webhook: "Webhook HMAC",
};

export function AlertsStatusCard({
  apiKey,
  tenant,
  selectedStore,
  incidents,
}: {
  apiKey?: string | null;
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

  const [destinations, setDestinations] = useState<AlertDestinationItem[]>([]);
  const [showAddForm, setShowAddForm] = useState(false);
  const [channel, setChannel] = useState<AlertChannelType>("slack");
  const [name, setName] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [signingSecret, setSigningSecret] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadDestinations = useCallback(async () => {
    if (!selectedStore?.id) {
      setDestinations([]);
      return;
    }
    try {
      const items = await listAlertDestinations(apiKey, selectedStore.id);
      setDestinations(items);
    } catch {
      // Optional destination list; keep existing summary visible
    }
  }, [apiKey, selectedStore?.id]);

  useEffect(() => {
    void loadDestinations();
  }, [loadDestinations]);

  async function handleAddDestination(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!selectedStore?.id) return;
    setSubmitting(true);
    setError(null);
    setFeedback(null);
    try {
      await createAlertDestination(apiKey, selectedStore.id, {
        channel,
        name: name.trim(),
        target_url: targetUrl.trim(),
        signing_secret:
          channel === "webhook" && signingSecret.trim()
            ? signingSecret.trim()
            : undefined,
        min_occurrences: 1,
        cooldown_minutes: 60,
      });
      setName("");
      setTargetUrl("");
      setSigningSecret("");
      setShowAddForm(false);
      setFeedback("Destination d'alerte ajoutée et chiffrée au repos.");
      await loadDestinations();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible d'ajouter cette destination."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleTest(dest: AlertDestinationItem): Promise<void> {
    if (!selectedStore?.id) return;
    setTestingId(dest.id);
    setError(null);
    setFeedback(null);
    try {
      const res = await testAlertDestination(apiKey, selectedStore.id, dest.id);
      if (res.status === "sent") {
        setFeedback(`Alerte de test envoyée vers « ${dest.name} ».`);
      } else {
        setError(`Échec du test sur « ${dest.name} » : ${res.error ?? res.status}`);
      }
      await loadDestinations();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Échec de l'envoi de test."
      );
    } finally {
      setTestingId(null);
    }
  }

  async function handleDelete(dest: AlertDestinationItem): Promise<void> {
    if (!selectedStore?.id) return;
    setError(null);
    setFeedback(null);
    try {
      await deleteAlertDestination(apiKey, selectedStore.id, dest.id);
      setFeedback(`Destination « ${dest.name} » supprimée.`);
      await loadDestinations();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Suppression impossible."
      );
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Bell className="h-4 w-4 text-[#83f0bd]" />
            Alertes unifiées (Email, Slack, Teams, Webhook)
          </CardTitle>
          {selectedStore ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setShowAddForm((v) => !v)}
            >
              <Plus className="h-3.5 w-3.5" />
              {showAddForm ? "Fermer" : "Ajouter"}
            </Button>
          ) : null}
        </div>
        <CardDescription>
          Centralisez toutes vos destinations d&apos;alertes (Checkout &amp; CSP)
          au même endroit. Envoi uniquement sur incident confirmé.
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
              <div className="truncate text-xs text-[#9bb0a7]">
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
              <div className="truncate text-xs text-[#9bb0a7]">
                {slackHost ? `HTTPS • ${slackHost}` : "Aucun webhook défini"}
              </div>
            </div>
          </div>
          <Badge tone={effectiveSlack ? "success" : "neutral"}>
            {effectiveSlack ? "Connecté" : "Optionnel"}
          </Badge>
        </div>

        {destinations.map((dest) => (
          <div
            key={dest.id}
            className="flex items-center justify-between gap-2 rounded-[13px] border border-[var(--line)] bg-white/[0.025] px-3.5 py-2.5"
          >
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="grid h-8 w-8 shrink-0 place-items-center rounded-[10px] border border-[#83f0bd]/22 bg-[#45d6a0]/10 text-[#83f0bd]">
                <Webhook className="h-4 w-4" />
              </span>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5 text-xs font-semibold text-[#edf0f9]">
                  <span className="truncate">{dest.name}</span>
                  <Badge tone="info">{CHANNEL_LABELS[dest.channel]}</Badge>
                </div>
                <div className="truncate text-xs text-[#9bb0a7]">
                  {dest.target_host}
                </div>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={testingId === dest.id}
                onClick={() => void handleTest(dest)}
                aria-label={`Tester ${dest.name}`}
              >
                <Send className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void handleDelete(dest)}
                aria-label={`Supprimer ${dest.name}`}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        ))}

        {showAddForm && selectedStore ? (
          <form
            onSubmit={handleAddDestination}
            className="space-y-2.5 rounded-[14px] border border-[#83f0bd]/25 bg-[#081512]/70 p-3.5"
          >
            <div>
              <label
                htmlFor="unified-alert-channel"
                className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
              >
                Canal de notification
              </label>
              <select
                id="unified-alert-channel"
                value={channel}
                onChange={(e) => setChannel(e.target.value as AlertChannelType)}
                className="h-9 w-full rounded-[10px] border border-[var(--line)] bg-[#0b1514] px-3 text-xs text-[#edf0f9] focus:border-[#83f0bd]/45 focus:outline-none"
              >
                <option value="slack">Slack (Incoming Webhook)</option>
                <option value="teams">Microsoft Teams (Adaptive Card)</option>
                <option value="webhook">Webhook HTTPS (JSON + HMAC)</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="unified-alert-name"
                className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
              >
                Nom du canal
              </label>
              <Input
                id="unified-alert-name"
                placeholder="ex. #alertes-shopify"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div>
              <label
                htmlFor="unified-alert-url"
                className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
              >
                URL HTTPS de destination
              </label>
              <Input
                id="unified-alert-url"
                type="url"
                placeholder="https://hooks.slack.com/services/…"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                required
              />
            </div>
            {channel === "webhook" ? (
              <div>
                <label
                  htmlFor="unified-alert-hmac"
                  className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Secret HMAC-SHA256 (optionnel)
                </label>
                <Input
                  id="unified-alert-hmac"
                  type="password"
                  placeholder="Min. 8 caractères"
                  value={signingSecret}
                  onChange={(e) => setSigningSecret(e.target.value)}
                />
              </div>
            ) : null}
            <Button
              type="submit"
              size="sm"
              variant="primary"
              disabled={submitting}
              className="w-full"
            >
              {submitting ? "Validation Anti-SSRF…" : "Enregistrer la destination"}
            </Button>
          </form>
        ) : null}

        {error ? (
          <div
            role="alert"
            className="rounded-[10px] border border-[#fb8294]/30 bg-[#c2405c]/15 px-3 py-2 text-xs text-[#f8b2be]"
          >
            {error}
          </div>
        ) : null}
        {feedback ? (
          <div className="rounded-[10px] border border-[#56d6a8]/30 bg-[#2fa67e]/15 px-3 py-2 text-xs text-[#b5f2db]">
            {feedback}
          </div>
        ) : null}

        <div className="flex items-center justify-between pt-1 text-xs text-[#9bb0a7]">
          <span>Dernière alerte expédiée</span>
          <span className="font-mono text-[#dce8e1]">
            {lastAlertSentAt ? formatDateTime(lastAlertSentAt) : "Aucune"}
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

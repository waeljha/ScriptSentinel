"use client";

import React, { useState } from "react";
import { Bell, Lock, Plus, Send, Trash2 } from "lucide-react";
import type {
  AlertChannelType,
  AlertDestinationItem,
  CspOverview,
} from "@/lib/types";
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

const CHANNEL_LABELS: Record<AlertChannelType, string> = {
  slack: "Slack (Block Kit)",
  teams: "Microsoft Teams (Adaptive Card)",
  webhook: "Webhook générique (JSON + HMAC)",
};

export function CspAlertsPanel({
  overview,
  destinations,
  onSaveProjectPolicy,
  onCreateDestination,
  onToggleDestination,
  onDeleteDestination,
  onTestDestination,
}: {
  overview: CspOverview;
  destinations: AlertDestinationItem[];
  onSaveProjectPolicy: (payload: {
    csp_alert_threshold: number;
    csp_alert_cooldown_minutes: number;
  }) => Promise<void>;
  onCreateDestination: (payload: {
    channel: AlertChannelType;
    name: string;
    target_url: string;
    signing_secret?: string;
    min_occurrences: number;
    cooldown_minutes: number;
  }) => Promise<void>;
  onToggleDestination: (dest: AlertDestinationItem) => Promise<void>;
  onDeleteDestination: (dest: AlertDestinationItem) => Promise<void>;
  onTestDestination: (dest: AlertDestinationItem) => Promise<void>;
}): React.ReactElement {
  const [threshold, setThreshold] = useState(
    String(overview.csp_alert_threshold)
  );
  const [cooldown, setCooldown] = useState(
    String(overview.csp_alert_cooldown_minutes)
  );
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [channel, setChannel] = useState<AlertChannelType>("slack");
  const [name, setName] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [signingSecret, setSigningSecret] = useState("");
  const [minOcc, setMinOcc] = useState("1");
  const [destCooldown, setDestCooldown] = useState("60");
  const [creating, setCreating] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);

  async function handleSavePolicy(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setSavingPolicy(true);
    try {
      await onSaveProjectPolicy({
        csp_alert_threshold: Math.max(1, Number(threshold) || 1),
        csp_alert_cooldown_minutes: Math.max(1, Number(cooldown) || 60),
      });
    } finally {
      setSavingPolicy(false);
    }
  }

  async function handleCreate(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setCreating(true);
    try {
      await onCreateDestination({
        channel,
        name: name.trim(),
        target_url: targetUrl.trim(),
        signing_secret:
          channel === "webhook" && signingSecret.trim()
            ? signingSecret.trim()
            : undefined,
        min_occurrences: Math.max(1, Number(minOcc) || 1),
        cooldown_minutes: Math.max(1, Number(destCooldown) || 60),
      });
      setName("");
      setTargetUrl("");
      setSigningSecret("");
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Bell className="h-4 w-4 text-[#83f0bd]" />
              Règles anti-bruit du projet
            </CardTitle>
            <CardDescription>
              Regroupe les alertes par lot, ignore les statuts Attendu/Ignoré et
              applique une fenêtre de silence.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSavePolicy} className="space-y-3">
              <div>
                <label
                  htmlFor="csp-policy-threshold"
                  className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Seuil minimal d&apos;occurrences par groupe
                </label>
                <Input
                  id="csp-policy-threshold"
                  type="number"
                  min={1}
                  max={10000}
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                />
              </div>
              <div>
                <label
                  htmlFor="csp-policy-cooldown"
                  className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Fenêtre de silence par groupe (minutes)
                </label>
                <Input
                  id="csp-policy-cooldown"
                  type="number"
                  min={1}
                  max={10080}
                  value={cooldown}
                  onChange={(e) => setCooldown(e.target.value)}
                />
              </div>
              <Button
                type="submit"
                size="sm"
                variant="outline"
                disabled={savingPolicy}
                className="w-full"
              >
                {savingPolicy
                  ? "Enregistrement…"
                  : "Mettre à jour les seuils CSP"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Plus className="h-4 w-4 text-[#83f0bd]" />
              Ajouter une destination
            </CardTitle>
            <CardDescription>
              URL HTTPS validée Anti-SSRF et chiffrée au repos (jamais réexposée
              en clair).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreate} className="space-y-2.5">
              <select
                aria-label="Canal d'alerte"
                value={channel}
                onChange={(e) => setChannel(e.target.value as AlertChannelType)}
                className="w-full rounded-[11px] border border-[var(--line)] bg-[#0b1514] px-3 py-2 text-xs text-[#edf0f9] focus:outline-none"
              >
                <option value="slack">Slack (Incoming Webhook)</option>
                <option value="teams">Microsoft Teams (Webhook / Workflow)</option>
                <option value="webhook">Webhook générique HTTPS</option>
              </select>
              <Input
                aria-label="Nom de la destination d'alerte"
                placeholder="Nom (ex: #secops-prod)"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
              <Input
                aria-label="URL HTTPS du webhook de destination"
                placeholder="https://hooks.slack.com/services/…"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                required
              />
              {channel === "webhook" ? (
                <Input
                  aria-label="Secret HMAC-SHA256 (optionnel)"
                  type="password"
                  placeholder="Secret HMAC-SHA256 (optionnel, min 8 car.)"
                  value={signingSecret}
                  onChange={(e) => setSigningSecret(e.target.value)}
                />
              ) : null}
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label
                    htmlFor="csp-dest-min-occ"
                    className="mb-1 block text-xs text-[#9bb0a7]"
                  >
                    Seuil min.
                  </label>
                  <Input
                    id="csp-dest-min-occ"
                    type="number"
                    min={1}
                    value={minOcc}
                    onChange={(e) => setMinOcc(e.target.value)}
                  />
                </div>
                <div>
                  <label
                    htmlFor="csp-dest-cooldown"
                    className="mb-1 block text-xs text-[#9bb0a7]"
                  >
                    Silence (min)
                  </label>
                  <Input
                    id="csp-dest-cooldown"
                    type="number"
                    min={1}
                    value={destCooldown}
                    onChange={(e) => setDestCooldown(e.target.value)}
                  />
                </div>
              </div>
              <Button type="submit" disabled={creating} className="w-full">
                {creating ? "Validation SSRF…" : "Enregistrer la destination"}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="text-sm">
            Destinations configurées ({destinations.length})
          </CardTitle>
          <CardDescription>
            Chaque alerte indique explicitement le motif d&apos;envoi (nouvelle
            violation, régression après résolution, seuil ou rappel après
            silence).
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {destinations.length === 0 ? (
            <p className="rounded-[13px] border border-[var(--line)] bg-white/[0.015] p-6 text-center text-xs text-[#8992aa]">
              Aucune destination Slack, Teams ou Webhook configurée pour ce
              projet.
            </p>
          ) : (
            destinations.map((dest) => (
              <div
                key={dest.id}
                className="rounded-[14px] border border-[var(--line)] bg-white/[0.02] p-3.5"
              >
                <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-[#eef5f1]">
                        {dest.name}
                      </span>
                      <Badge tone="info">
                        {CHANNEL_LABELS[dest.channel] ?? dest.channel}
                      </Badge>
                      <Badge tone={dest.is_enabled ? "success" : "neutral"}>
                        {dest.is_enabled ? "Actif" : "En pause"}
                      </Badge>
                      {dest.has_signing_secret ? (
                        <Badge tone="neutral">
                          <Lock className="mr-1 h-2.5 w-2.5" />
                          HMAC-SHA256
                        </Badge>
                      ) : null}
                    </div>
                    <div className="font-mono text-[11px] text-[#8992aa]">
                      {dest.target_hint} • seuil {dest.min_occurrences}× •
                      silence {dest.cooldown_minutes} min
                    </div>
                    {dest.last_reason ? (
                      <div className="text-[11px] text-[#a5e8cc]">
                        Dernier statut ({dest.last_status ?? "—"}) :{" "}
                        {dest.last_reason}
                        {dest.last_sent_at
                          ? ` • ${formatDateTime(dest.last_sent_at)}`
                          : ""}
                      </div>
                    ) : null}
                    {dest.last_error ? (
                      <div className="text-[11px] text-[#f8b2be]">
                        Erreur : {dest.last_error}
                      </div>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-1.5">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={testingId === dest.id}
                      onClick={async () => {
                        setTestingId(dest.id);
                        try {
                          await onTestDestination(dest);
                        } finally {
                          setTestingId(null);
                        }
                      }}
                    >
                      <Send className="h-3.5 w-3.5" />
                      {testingId === dest.id ? "Envoi…" : "Tester"}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void onToggleDestination(dest)}
                    >
                      {dest.is_enabled ? "Pause" : "Activer"}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="danger"
                      aria-label={`Supprimer ${dest.name}`}
                      onClick={() => void onDeleteDestination(dest)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { KeyRound, UserPlus, AlertCircle, CheckCircle2 } from "lucide-react";
import {
  createCheckoutSession,
  createTenant,
  getMyTenant,
} from "@/lib/api";
import { setStoredApiKey } from "@/lib/auth-store";
import type { PlanTier } from "@/lib/types";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

export function TenantAuthPanel({
  defaultPlan = "starter",
  title = "Accéder à votre espace ScriptSentinel",
}: {
  defaultPlan?: PlanTier;
  title?: string;
}): React.ReactElement {
  const [mode, setMode] = useState<"login" | "register">("register");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [plan, setPlan] = useState<PlanTier>(defaultPlan);
  const [slackWebhook, setSlackWebhook] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdKey, setCreatedKey] = useState<string | null>(null);

  useEffect(() => {
    setPlan(defaultPlan);
  }, [defaultPlan]);

  async function handleLogin(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    const trimmed = apiKeyInput.trim();
    if (!trimmed) {
      setError("Veuillez saisir votre clé API (ss_live_...).");
      return;
    }
    setLoading(true);
    try {
      await getMyTenant(trimmed);
      setStoredApiKey(trimmed);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Clé API invalide ou inactive."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    if (!name.trim() || !email.trim()) {
      setError("Veuillez renseigner le nom de l'organisation et l'email.");
      return;
    }
    setLoading(true);
    try {
      const created = await createTenant({
        name: name.trim(),
        email: email.trim(),
        plan: "free",
        slack_webhook_url: slackWebhook.trim() || undefined,
      });
      setCreatedKey(created.api_key);
      setStoredApiKey(created.api_key);
      if (plan !== "free") {
        const checkout = await createCheckoutSession(created.api_key, plan);
        window.location.assign(checkout.checkout_url);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de créer le compte tenant."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto max-w-xl py-12">
      <Card>
        <CardHeader>
          <CardTitle className="font-serif text-2xl font-normal">
            {title}
          </CardTitle>
          <CardDescription>
            Connectez une clé API existante (<code>ss_live_…</code>) ou créez un
            compte marchand / agence instantanément.
          </CardDescription>
          <div className="mt-3 flex gap-2">
            <Button
              variant={mode === "register" ? "primary" : "outline"}
              size="sm"
              onClick={() => {
                setMode("register");
                setError(null);
              }}
            >
              <UserPlus className="h-4 w-4" />
              Créer un compte
            </Button>
            <Button
              variant={mode === "login" ? "primary" : "outline"}
              size="sm"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
            >
              <KeyRound className="h-4 w-4" />
              J&apos;ai une clé API
            </Button>
          </div>
        </CardHeader>

        <CardContent>
          {error ? (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-2xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-800"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          ) : null}

          {createdKey ? (
            <div className="mb-4 rounded-2xl border border-emerald-200 bg-emerald-50 p-3.5 text-sm text-emerald-900">
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                Clé API générée et connectée :
              </div>
              <code className="mt-1 block break-all rounded-xl bg-white px-2.5 py-1.5 text-xs">
                {createdKey}
              </code>
            </div>
          ) : null}

          {mode === "login" ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label
                  htmlFor="api-key-input"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-[#5b6275]"
                >
                  Clé API Tenant
                </label>
                <Input
                  id="api-key-input"
                  type="password"
                  placeholder="ss_live_..."
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" disabled={loading} className="w-full">
                {loading ? "Vérification…" : "Se connecter au Dashboard"}
              </Button>
            </form>
          ) : (
            <form onSubmit={handleRegister} className="space-y-4">
              <div>
                <label
                  htmlFor="tenant-name"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-[#5b6275]"
                >
                  Nom de la marque ou de l&apos;agence
                </label>
                <Input
                  id="tenant-name"
                  placeholder="Ex: Maison Lumière / Agence Horizon"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="tenant-email"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-[#5b6275]"
                >
                  Email d&apos;alerte &amp; facturation
                </label>
                <Input
                  id="tenant-email"
                  type="email"
                  placeholder="secops@votremarque.fr"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="tenant-plan"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-[#5b6275]"
                >
                  Palier initial
                </label>
                <select
                  id="tenant-plan"
                  value={plan}
                  onChange={(e) => setPlan(e.target.value as PlanTier)}
                  className="flex h-10 w-full rounded-2xl border border-slate-200/90 bg-white/90 px-3.5 py-2 text-sm text-[#12141c] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/60"
                >
                  <option value="starter">
                    Starter — 39 €/mois HT (1 boutique • 6 h • 150 runs/mois)
                  </option>
                  <option value="professional">
                    Professional — 89 €/mois HT (5 boutiques • 1 h • 4 000 runs/mois)
                  </option>
                  <option value="agency">
                    Agency — 229 €/mois HT (25 boutiques • 15 min • 75 000 runs/mois)
                  </option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="tenant-slack"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-[#5b6275]"
                >
                  Webhook Slack (optionnel, HTTPS uniquement)
                </label>
                <Input
                  id="tenant-slack"
                  placeholder="https://hooks.slack.com/services/..."
                  value={slackWebhook}
                  onChange={(e) => setSlackWebhook(e.target.value)}
                />
              </div>
              <Button type="submit" disabled={loading} className="w-full">
                {loading
                  ? "Création du compte & redirection Stripe…"
                  : "Continuer vers le paiement Stripe"}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, KeyRound, UserPlus } from "lucide-react";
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
    <div className="mx-auto max-w-xl py-8">
      <Card>
        <CardHeader>
          <CardTitle className="font-display text-xl font-bold text-[#f3f4fa]">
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
              <UserPlus className="h-3.5 w-3.5" />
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
              <KeyRound className="h-3.5 w-3.5" />
              J&apos;ai une clé API
            </Button>
          </div>
        </CardHeader>

        <CardContent>
          {error ? (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-xl border border-[#fb8294]/30 bg-[#c2405c]/15 p-3.5 text-xs text-[#f8b2be]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
              <span>{error}</span>
            </div>
          ) : null}

          {createdKey ? (
            <div className="mb-4 rounded-xl border border-[#56d6a8]/30 bg-[#2fa67e]/15 p-3.5 text-xs text-[#b5f2db]">
              <div className="flex items-center gap-2 font-semibold text-[#6de0b5]">
                <CheckCircle2 className="h-4 w-4" />
                Clé API générée et connectée :
              </div>
              <code className="mt-1.5 block break-all rounded-lg border border-white/[0.1] bg-[#040812]/80 px-2.5 py-1.5 text-[11px] text-[#6de0b5]">
                {createdKey}
              </code>
            </div>
          ) : null}

          {mode === "login" ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label
                  htmlFor="api-key-input"
                  className="mb-1.5 block text-[10px] font-bold uppercase tracking-wider text-[#8793aa]"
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
                  className="mb-1.5 block text-[10px] font-bold uppercase tracking-wider text-[#8793aa]"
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
                  className="mb-1.5 block text-[10px] font-bold uppercase tracking-wider text-[#8793aa]"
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
                  className="mb-1.5 block text-[10px] font-bold uppercase tracking-wider text-[#8793aa]"
                >
                  Palier initial
                </label>
                <select
                  id="tenant-plan"
                  value={plan}
                  onChange={(e) => setPlan(e.target.value as PlanTier)}
                  className="flex h-10 w-full rounded-[11px] border border-[#bde2d8]/18 bg-[#091213] px-3.5 py-2 text-xs text-[#eef5f1] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#83f0bd]/35"
                >
                  <option value="free" className="bg-[#091213]">
                    Gratuit — Découverte (1 boutique • 6 h • 20 runs/mois)
                  </option>
                  <option value="starter" className="bg-[#091213]">
                    Starter — 39 €/mois HT (1 boutique • 6 h • 150 runs/mois)
                  </option>
                  <option value="professional" className="bg-[#091213]">
                    Professional — 89 €/mois HT (5 boutiques • 1 h • 4 000 runs/mois)
                  </option>
                  <option value="agency" className="bg-[#091213]">
                    Agency — 229 €/mois HT (10 boutiques • 1 h / 15 min prioritaire • 10 000 runs/mois)
                  </option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="tenant-slack"
                  className="mb-1.5 block text-[10px] font-bold uppercase tracking-wider text-[#8793aa]"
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
                  ? "Création du compte…"
                  : plan === "free"
                    ? "Créer mon espace gratuit"
                    : "Continuer vers le paiement Stripe"}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

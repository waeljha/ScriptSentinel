"use client";

import React, { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Lock,
  Mail,
  ShieldCheck,
  UserPlus,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  authLogin,
  authRegister,
  authRequestMagicLink,
  authVerifyMagicLink,
  createCheckoutSession,
} from "@/lib/api";
import { setAuthSession } from "@/lib/auth-store";
import type { PlanTier } from "@/lib/types";

type AuthMode = "login" | "register" | "magic";

export function TenantAuthPanel({
  defaultPlan = "professional",
  title = "Connexion à votre espace ScriptSentinel",
  onAuthenticated,
}: {
  defaultPlan?: PlanTier;
  title?: string;
  onAuthenticated?: () => void;
}): React.ReactElement {
  const [mode, setMode] = useState<AuthMode>("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [plan, setPlan] = useState<PlanTier>(defaultPlan);
  const [slackWebhook, setSlackWebhook] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  // Auto-handle single-use magic link token when arriving from email (`?magic_token=...`)
  useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    const magicToken = params.get("magic_token");
    if (!magicToken) return;

    let cancelled = false;
    async function verifyToken(tok: string): Promise<void> {
      setLoading(true);
      setError(null);
      try {
        const session = await authVerifyMagicLink({ token: tok });
        if (cancelled) return;
        setAuthSession(session);
        const cleanUrl = window.location.pathname;
        window.history.replaceState({}, "", cleanUrl);
        onAuthenticated?.();
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error
              ? err.message
              : "Lien magique invalide ou expiré."
          );
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void verifyToken(magicToken);
    return () => {
      cancelled = true;
    };
  }, [onAuthenticated]);

  async function handleLogin(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const session = await authLogin({
        email: email.trim(),
        password,
      });
      setAuthSession(session);
      onAuthenticated?.();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Email ou mot de passe invalide."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const session = await authRegister({
        name: name.trim(),
        email: email.trim(),
        password,
        plan,
        slack_webhook_url: slackWebhook.trim() || undefined,
      });
      // Confirm session is active before any redirect or checkout transition
      setAuthSession(session);

      if (plan !== "free") {
        try {
          const checkout = await createCheckoutSession(null, plan);
          window.location.assign(checkout.checkout_url);
          return;
        } catch (stripeErr) {
          setError(
            stripeErr instanceof Error
              ? `Compte créé (session active). Paiement Stripe indisponible pour l'instant : ${stripeErr.message}`
              : "Compte créé (session active), mais la redirection Stripe a échoué."
          );
          onAuthenticated?.();
          return;
        }
      }

      onAuthenticated?.();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de créer le compte."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleMagicLink(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const res = await authRequestMagicLink(email.trim());
      setInfo(res.detail);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible d'envoyer le lien de connexion."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto max-w-xl py-8">
      <Card>
        <CardHeader>
          <div className="mb-2 inline-flex w-fit items-center gap-1.5 rounded-[10px] border border-[#83f0bd]/25 bg-[#2fa67e]/15 px-2.5 py-1 text-xs font-bold text-[#83f0bd]">
            <ShieldCheck className="h-3.5 w-3.5" />
            Session sécurisée HttpOnly
          </div>
          <CardTitle className="text-xl">{title}</CardTitle>
          <CardDescription>
            Connectez-vous par email et mot de passe ou demandez un lien magique
            de connexion sans mot de passe (valable 15 minutes).
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4">
          <div
            role="tablist"
            aria-label="Mode d'authentification"
            className="grid grid-cols-3 gap-1.5 rounded-[13px] border border-[#bde2d8]/12 bg-[#070f10]/80 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              onClick={() => {
                setMode("login");
                setError(null);
                setInfo(null);
              }}
              className={`flex items-center justify-center gap-1.5 rounded-[10px] py-2 text-xs font-semibold transition-all ${
                mode === "login"
                  ? "bg-white/10 text-[#eef5f1]"
                  : "text-[#9bb0a7] hover:text-[#eef5f1]"
              }`}
            >
              <Lock className="h-3.5 w-3.5" />
              Connexion
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "register"}
              onClick={() => {
                setMode("register");
                setError(null);
                setInfo(null);
              }}
              className={`flex items-center justify-center gap-1.5 rounded-[10px] py-2 text-xs font-semibold transition-all ${
                mode === "register"
                  ? "bg-white/10 text-[#eef5f1]"
                  : "text-[#9bb0a7] hover:text-[#eef5f1]"
              }`}
            >
              <UserPlus className="h-3.5 w-3.5" />
              Créer un compte
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "magic"}
              onClick={() => {
                setMode("magic");
                setError(null);
                setInfo(null);
              }}
              className={`flex items-center justify-center gap-1.5 rounded-[10px] py-2 text-xs font-semibold transition-all ${
                mode === "magic"
                  ? "bg-white/10 text-[#eef5f1]"
                  : "text-[#9bb0a7] hover:text-[#eef5f1]"
              }`}
            >
              <Mail className="h-3.5 w-3.5" />
              Lien magique
            </button>
          </div>

          {mode === "login" ? (
            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label
                  htmlFor="auth-login-email"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Email professionnel
                </label>
                <Input
                  id="auth-login-email"
                  type="email"
                  autoComplete="email"
                  placeholder="ops@votre-boutique.fr"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="auth-login-password"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Mot de passe
                </label>
                <Input
                  id="auth-login-password"
                  type="password"
                  autoComplete="current-password"
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" disabled={loading} className="w-full">
                {loading ? "Connexion en cours…" : "Se connecter"}
              </Button>
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => {
                    setMode("magic");
                    setError(null);
                    setInfo(null);
                  }}
                  className="text-xs font-medium text-[#83f0bd] underline-offset-4 hover:underline"
                >
                  Mot de passe oublié ? Recevoir un lien magique
                </button>
              </div>
            </form>
          ) : mode === "register" ? (
            <form onSubmit={handleRegister} className="space-y-3">
              <div>
                <label
                  htmlFor="tenant-name"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Nom de votre entreprise ou agence
                </label>
                <Input
                  id="tenant-name"
                  placeholder="Ex: Maison Lumière ou Agence Horizon"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="tenant-email"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Email professionnel
                </label>
                <Input
                  id="tenant-email"
                  type="email"
                  autoComplete="email"
                  placeholder="ops@votre-boutique.fr"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="tenant-password"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Mot de passe (8 caractères minimum)
                </label>
                <Input
                  id="tenant-password"
                  type="password"
                  autoComplete="new-password"
                  minLength={8}
                  placeholder="Choisissez un mot de passe robuste"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="tenant-plan"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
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
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Webhook Slack (optionnel, chiffré au repos)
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
                    : "Créer mon compte et continuer vers Stripe"}
              </Button>
            </form>
          ) : (
            <form onSubmit={handleMagicLink} className="space-y-3">
              <div>
                <label
                  htmlFor="magic-email"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Email de votre compte
                </label>
                <Input
                  id="magic-email"
                  type="email"
                  autoComplete="email"
                  placeholder="ops@votre-boutique.fr"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" disabled={loading} className="w-full">
                {loading
                  ? "Envoi en cours…"
                  : "Recevoir un lien de connexion (15 min)"}
              </Button>
            </form>
          )}

          {info ? (
            <div className="flex items-start gap-2 rounded-xl border border-[#83f0bd]/30 bg-[#2fa67e]/15 p-3 text-xs text-[#d7ffec]">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#83f0bd]" />
              <span>{info}</span>
            </div>
          ) : null}

          {error ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-[#fb8294]/30 bg-[#c2405c]/15 p-3 text-xs text-[#ffd0d9]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
              <span>{error}</span>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

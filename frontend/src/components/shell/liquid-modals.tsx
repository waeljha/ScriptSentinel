"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Check,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import {
  ApiClientError,
  createPublicAudit,
  getPublicTrialStatus,
} from "@/lib/api";
import { useApiKey, useAuthSession } from "@/lib/auth-store";
import { DEMO_STORES } from "@/lib/demo-reports";
import { getStoredDemoTrial } from "@/lib/device-fingerprint";
import type { PublicTrialStatus } from "@/lib/types";
import { normalizeStoreUrlInput } from "@/lib/utils";
import { useWorkspace } from "./workspace-context";

export function NewAuditModal(): React.ReactElement | null {
  const router = useRouter();
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isAuthenticated = session.authenticated || Boolean(apiKey);
  const { newAuditOpen, newAuditDefaultUrl, closeNewAuditModal, pushToast } =
    useWorkspace();
  const [rawUrl, setRawUrl] = useState(newAuditDefaultUrl);
  const [submitting, setSubmitting] = useState(false);
  const [checkingTrial, setCheckingTrial] = useState(false);
  const [trialStatus, setTrialStatus] = useState<PublicTrialStatus | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!newAuditOpen) return;
    setRawUrl(newAuditDefaultUrl);
    setError(null);

    let cancelled = false;
    async function loadTrial(): Promise<void> {
      if (isAuthenticated) {
        setTrialStatus({
          limit: 1,
          used: false,
          remaining_audits: 1,
          existing_public_token: null,
          existing_store_domain: null,
          existing_report_url: null,
        });
        return;
      }
      setCheckingTrial(true);
      try {
        const remote = await getPublicTrialStatus(null);
        if (!cancelled) {
          setTrialStatus(remote);
        }
      } catch {
        const local = getStoredDemoTrial();
        if (!cancelled) {
          setTrialStatus(
            local
              ? {
                  limit: 1,
                  used: true,
                  remaining_audits: 0,
                  existing_public_token: local.token,
                  existing_store_domain: local.storeDomain,
                  existing_report_url: local.reportUrl,
                }
              : {
                  limit: 1,
                  used: false,
                  remaining_audits: 1,
                  existing_public_token: null,
                  existing_store_domain: null,
                  existing_report_url: null,
                }
          );
        }
      } finally {
        if (!cancelled) setCheckingTrial(false);
      }
    }

    void loadTrial();
    return () => {
      cancelled = true;
    };
  }, [newAuditOpen, newAuditDefaultUrl, isAuthenticated]);

  useEffect(() => {
    if (!newAuditOpen) return;
    function onKeyDown(event: KeyboardEvent): void {
      if (event.key === "Escape" && !submitting) {
        closeNewAuditModal();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [newAuditOpen, submitting, closeNewAuditModal]);

  if (!newAuditOpen) return null;

  const isExhausted =
    !isAuthenticated &&
    trialStatus !== null &&
    trialStatus.remaining_audits <= 0;

  async function launchDemoAudit(inputUrl: string): Promise<void> {
    setError(null);
    const normalized = normalizeStoreUrlInput(inputUrl);
    if (!normalized) {
      setError("Saisissez une URL Shopify valide commençant par https://");
      return;
    }
    setSubmitting(true);
    try {
      const created = await createPublicAudit(normalized, false);
      closeNewAuditModal();
      pushToast(`Audit démarré pour ${created.store_domain}`);
      router.push(`/audit/${encodeURIComponent(created.public_token)}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === "free_trial_exhausted") {
        setTrialStatus({
          limit: 1,
          used: true,
          remaining_audits: 0,
          existing_public_token: err.existingPublicToken ?? null,
          existing_store_domain: err.existingStoreDomain ?? null,
          existing_report_url: err.existingReportUrl ?? null,
        });
        setError(null);
      } else if (err instanceof ApiClientError && err.code === "ssrf_blocked") {
        setError(
          `URL bloquée par la sécurité Anti-SSRF (${err.reason ?? "politique HTTPS"}) : ${err.message}`
        );
      } else {
        setError(
          err instanceof Error
            ? err.message
            : "Impossible de démarrer l'audit synthétique."
        );
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    await launchDemoAudit(rawUrl);
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-audit-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) closeNewAuditModal();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#020708]/75 p-4 backdrop-blur-md"
    >
      <div className="relative w-[min(460px,100%)] rounded-[22px] border border-[#bde2d8]/20 bg-[linear-gradient(145deg,rgba(19,31,29,0.97),rgba(9,16,18,0.98))] p-6 text-[var(--text)] shadow-[0_24px_90px_rgba(0,0,0,0.62),inset_0_1px_0_rgba(255,255,255,0.06)] backdrop-blur-2xl">
        <button
          type="button"
          onClick={closeNewAuditModal}
          disabled={submitting}
          aria-label="Fermer"
          className="absolute right-4 top-4 grid h-8 w-8 place-items-center rounded-[10px] border border-[#bde2d8]/12 bg-white/[0.03] text-[#9bb0a7] transition-colors hover:bg-white/[0.08] hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>

        <div className="flex items-center gap-2 text-xs font-extrabold text-[#e5f1e9]">
          <span className="ss-brand-mark grid h-7 w-7 place-items-center rounded-[10px]">
            <ShieldCheck className="h-4 w-4" />
          </span>
          <span>ScriptSentinel</span>
          {!isAuthenticated ? (
            <span
              className={`ml-auto mr-9 inline-flex items-center gap-1.5 rounded-[9px] border px-2 py-0.5 text-xs font-bold ${
                isExhausted
                  ? "border-[#ebbd74]/25 bg-[#a97a2a]/15 text-[#ebbd74]"
                  : "border-[#83f0bd]/25 bg-[#2fa67e]/15 text-[#83f0bd]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  isExhausted ? "bg-[#ebbd74]" : "bg-[#83f0bd]"
                }`}
              />
              {checkingTrial
                ? "Vérification…"
                : isExhausted
                  ? "Essai utilisé (0 / 1)"
                  : "1 essai gratuit"}
            </span>
          ) : null}
        </div>

        {isExhausted ? (
          <div className="mt-5 space-y-4">
            <div>
              <h2
                id="new-audit-modal-title"
                className="font-display text-2xl font-bold tracking-tight text-[#eef5f1]"
              >
                Votre audit gratuit a déjà été utilisé.
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-[#9bb0a7]">
                ScriptSentinel offre{" "}
                <strong className="text-[#eef5f1]">
                  1 audit Shopify gratuit par visiteur
                </strong>{" "}
                pour tester votre boutique en conditions réelles. Vous pouvez
                rouvrir votre rapport ou explorer nos rapports de démonstration.
              </p>
            </div>

            {trialStatus?.existing_public_token ? (
              <div className="rounded-[14px] border border-[#83f0bd]/18 bg-[#4dba80]/8 p-3.5 text-xs text-[#c7dcd1]">
                <div className="flex items-center gap-2 font-semibold text-[#83f0bd]">
                  <Lock className="h-3.5 w-3.5" />
                  Votre rapport de démonstration reste accessible
                </div>
                <p className="mt-1 text-xs text-[#9eb0a6]">
                  Boutique analysée :{" "}
                  <strong className="text-[#eef5f1]">
                    {trialStatus.existing_store_domain ?? "Votre boutique"}
                  </strong>
                </p>
                <button
                  type="button"
                  onClick={() => {
                    const tok = trialStatus.existing_public_token;
                    closeNewAuditModal();
                    if (tok) {
                      router.push(`/audit/${encodeURIComponent(tok)}`);
                    }
                  }}
                  className="ss-glass ss-btn-primary mt-3 inline-flex h-10 w-full items-center justify-center gap-2 rounded-[12px] px-4 text-xs font-bold"
                >
                  <span>Ouvrir mon rapport d&apos;audit</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : null}

            <div className="flex flex-col gap-2 pt-1 sm:flex-row">
              <Link
                href="/dashboard"
                onClick={closeNewAuditModal}
                className={`inline-flex h-10 flex-1 items-center justify-center gap-2 rounded-[12px] px-4 text-xs font-bold ${
                  trialStatus?.existing_public_token
                    ? "ss-btn-quiet"
                    : "ss-glass ss-btn-primary"
                }`}
              >
                <span>Créer un compte (dès 39 €/mois)</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
              <button
                type="button"
                onClick={closeNewAuditModal}
                className="ss-btn-quiet inline-flex h-10 items-center justify-center rounded-[12px] px-4 text-xs font-semibold"
              >
                Fermer
              </button>
            </div>
          </div>
        ) : (
          <>
            <h2
              id="new-audit-modal-title"
              className="mt-5 font-display text-2xl font-bold tracking-tight text-[#eef5f1]"
            >
              Testez votre boutique Shopify.
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-[#9bb0a7]">
              Indiquez l&apos;adresse de votre boutique Shopify pour lancer
              votre audit complet (scripts, checkout mobile &amp; desktop, AI
              readiness et preuve WebM).
            </p>

            <div className="mt-4 flex items-start gap-2.5 rounded-[12px] border border-[#83f0bd]/14 bg-[#4dba80]/6 p-3 text-xs leading-relaxed text-[#b5c7be]">
              <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#85eab4]" />
              <span>
                <strong className="text-[#d7eee1]">
                  {isAuthenticated ? "Compte connecté." : "1 audit offert."}
                </strong>{" "}
                0 script installé sur votre boutique · arrêt strict avant
                paiement.
              </span>
            </div>

            <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
              <div>
                <label
                  htmlFor="modal-audit-url"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Lien du site Shopify
                </label>
                <input
                  id="modal-audit-url"
                  type="text"
                  placeholder="https://votre-boutique.com ou marque.myshopify.com"
                  value={rawUrl}
                  onChange={(e) => setRawUrl(e.target.value)}
                  disabled={submitting || checkingTrial}
                  autoFocus
                  required
                  className="h-11 w-full rounded-[11px] border border-[#bde2d8]/16 bg-[#04090a]/60 px-3.5 text-xs text-[#e8f1eb] placeholder:text-[#7c9087] focus:border-[#83f0bd]/55 focus:outline-none focus:ring-2 focus:ring-[#5ee09f]/15"
                />
              </div>

              <div className="flex flex-wrap items-center gap-1.5 text-xs text-[#9bb0a7]">
                <span>Voir un rapport exemple (0 essai consommé) :</span>
                {DEMO_STORES.map((item) => (
                  <button
                    key={item.domain}
                    type="button"
                    disabled={submitting}
                    onClick={() => {
                      closeNewAuditModal();
                      router.push(
                        `/audit/demo?store=${encodeURIComponent(item.domain)}`
                      );
                    }}
                    className="rounded-[8px] border border-[#bde2d8]/12 bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-[#b5c7be] transition-colors hover:border-[#83f0bd]/35 hover:bg-[#45d6a0]/12 hover:text-[#eef5f1]"
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {error ? (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-xl border border-[#fb8294]/30 bg-[#c2405c]/15 p-3 text-xs text-[#f8b2be]"
                >
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
                  <span>{error}</span>
                </div>
              ) : null}

              <button
                type="submit"
                disabled={submitting || checkingTrial}
                className="ss-glass ss-btn-primary inline-flex h-11 w-full items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold disabled:opacity-65"
              >
                <span>
                  {submitting
                    ? "Lancement de l'audit…"
                    : "Lancer mon audit gratuit"}
                </span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>

              <p className="text-center text-xs text-[#9bb0a7]">
                Analyse synthétique dual-viewport · protection Anti-SSRF active
              </p>
            </form>
          </>
        )}
      </div>
    </div>
  );
}

export function ToastRegion(): React.ReactElement {
  const { toasts } = useWorkspace();
  return (
    <div
      aria-live="polite"
      aria-atomic="false"
      className="ss-no-print pointer-events-none fixed bottom-6 right-6 z-50 grid gap-2"
    >
      {toasts.map((t) => (
        <div
          key={t.id}
          className="ss-toast pointer-events-auto flex min-w-[245px] max-w-[360px] items-center gap-2.5 rounded-[14px] border border-[#83f0bd]/22 bg-[#0d1915]/95 px-3.5 py-3 text-xs text-[#d7eee1] shadow-[0_14px_38px_rgba(0,0,0,0.4),inset_0_1px_0_rgba(255,255,255,0.07)] backdrop-blur-xl"
        >
          <Check className="h-4 w-4 shrink-0 text-[#83f0bd]" />
          <span>{t.message}</span>
        </div>
      ))}
    </div>
  );
}

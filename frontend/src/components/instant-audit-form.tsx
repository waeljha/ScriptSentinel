"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Globe, Play, ShieldAlert } from "lucide-react";
import { ApiClientError, createPublicAudit } from "@/lib/api";
import { normalizeStoreUrlInput } from "@/lib/utils";

const QUICK_SHOPIFY_STORES = [
  "https://theoodie.com",
  "https://allbirds.com",
  "https://gymshark.com",
];

export function InstantAuditForm(): React.ReactElement {
  const router = useRouter();
  const [rawUrl, setRawUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [existingToken, setExistingToken] = useState<string | null>(null);

  async function launchAudit(inputUrl: string): Promise<void> {
    setError(null);
    setExistingToken(null);
    const normalized = normalizeStoreUrlInput(inputUrl);
    if (!normalized) {
      setError("Veuillez saisir l'URL HTTPS de votre boutique Shopify.");
      return;
    }

    setSubmitting(true);
    try {
      const created = await createPublicAudit(normalized, false);
      router.push(`/audit/${encodeURIComponent(created.public_token)}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === "free_trial_exhausted") {
        setExistingToken(err.existingPublicToken ?? null);
        setError(
          err.message ||
            "Votre audit gratuit de démonstration (1 recherche Shopify par utilisateur) a déjà été utilisé."
        );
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
      setSubmitting(false);
    }
  }

  function handleSubmit(e: React.FormEvent): void {
    e.preventDefault();
    void launchAudit(rawUrl);
  }

  return (
    <div className="w-full max-w-2xl">
      <form
        onSubmit={handleSubmit}
        aria-label="Formulaire d'audit Shopify gratuit"
        className="ss-glass flex flex-col gap-2 rounded-[18px] p-2 sm:flex-row sm:items-center"
      >
        <div className="relative flex-1">
          <Globe className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-[#83f0bd]" />
          <input
            aria-label="URL de la boutique Shopify"
            placeholder="https://theoodie.com ou marque.myshopify.com"
            value={rawUrl}
            onChange={(e) => setRawUrl(e.target.value)}
            disabled={submitting}
            required
            className="h-10 w-full bg-transparent pl-10 pr-3 text-sm text-[#eef5f1] placeholder:text-[#667771] focus:outline-none disabled:opacity-60"
          />
        </div>
        <button
          type="submit"
          disabled={submitting}
          className="ss-glass ss-btn-primary inline-flex h-10 shrink-0 items-center justify-center gap-2 rounded-[13px] px-5 text-xs font-bold disabled:opacity-65"
        >
          <Play className="h-3.5 w-3.5" />
          <span>
            {submitting ? "Lancement Chromium…" : "Lancer l'audit gratuit"}
          </span>
        </button>
      </form>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-[#9bb0a7]">
        <span>Rapports de démo (0 essai consommé) :</span>
        {QUICK_SHOPIFY_STORES.map((url) => {
          const label = url.replace("https://", "");
          return (
            <Link
              key={url}
              href={`/audit/demo?store=${encodeURIComponent(label)}`}
              className="rounded-[9px] border border-[#bde2d8]/15 bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-[#b5c7be] transition-colors hover:border-[#83f0bd]/35 hover:bg-[#45d6a0]/15 hover:text-white"
            >
              {label}
            </Link>
          );
        })}
      </div>

      {error ? (
        <div
          role="alert"
          className="mt-3 flex flex-col gap-2 rounded-[14px] border border-[#fb8294]/30 bg-[#c2405c]/15 px-4 py-3 text-left text-xs text-[#f8b2be]"
        >
          <div className="flex items-start gap-2">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
            <span>{error}</span>
          </div>
          {existingToken ? (
            <Link
              href={`/audit/${encodeURIComponent(existingToken)}`}
              className="ml-6 font-bold text-[#83f0bd] underline hover:text-white"
            >
              Ouvrir mon rapport d&apos;audit gratuit →
            </Link>
          ) : null}
        </div>
      ) : null}

      <p className="mt-3 text-[11px] text-[#7c9087]">
        100 % Zero-Footprint : aucun script installé. Parcours réel Chromium{" "}
        <span className="font-semibold text-[#dce8e1]">
          Accueil → Produit → Panier → Clic Checkout
        </span>{" "}
        (arrêt strict avant paiement) avec vidéo WebM partageable.
      </p>
    </div>
  );
}

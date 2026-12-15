"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Search, ShieldAlert, Sparkles } from "lucide-react";
import { ApiClientError, createPublicAudit } from "@/lib/api";
import { normalizeStoreUrlInput } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export function InstantAuditForm(): React.ReactElement {
  const router = useRouter();
  const [rawUrl, setRawUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setError(null);

    const normalized = normalizeStoreUrlInput(rawUrl);
    if (!normalized) {
      setError("Veuillez saisir l'URL HTTPS de votre boutique Shopify.");
      return;
    }

    setSubmitting(true);
    try {
      const created = await createPublicAudit(normalized, false);
      router.push(`/audit/${encodeURIComponent(created.public_token)}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.code === "ssrf_blocked") {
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

  return (
    <div className="w-full max-w-2xl">
      <form
        onSubmit={handleSubmit}
        aria-label="Formulaire d'audit Shopify gratuit"
        className="flex flex-col gap-2 rounded-[2rem] border border-white/85 bg-white/80 p-2 shadow-float backdrop-blur-xl sm:flex-row sm:items-center"
      >
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-4 top-3.5 h-4 w-4 text-indigo-400" />
          <Input
            aria-label="URL de la boutique Shopify"
            placeholder="https://votre-boutique.com ou marque.myshopify.com"
            value={rawUrl}
            onChange={(e) => setRawUrl(e.target.value)}
            disabled={submitting}
            className="h-11 border-0 bg-transparent pl-11 text-sm shadow-none focus-visible:ring-0 sm:text-base"
            required
          />
        </div>
        <Button
          type="submit"
          variant="primary"
          size="lg"
          disabled={submitting}
          className="h-11 shrink-0 px-6"
        >
          <Sparkles className="h-4 w-4" />
          <span>
            {submitting ? "Lancement Chromium…" : "Lancer l'audit gratuit"}
          </span>
        </Button>
      </form>

      {error ? (
        <div
          role="alert"
          className="mt-3 flex items-start gap-2 rounded-2xl border border-rose-200/90 bg-rose-50/90 px-4 py-3 text-left text-sm text-rose-800 backdrop-blur-sm"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
          <span>{error}</span>
        </div>
      ) : null}

      <p className="mt-3.5 text-xs text-[#4a5268]">
        100 % Zero-Footprint : aucun script ni app à installer. Parcours réel{" "}
        <span className="font-medium text-[#12141c]">
          Accueil → Produit → Panier → Clic Checkout
        </span>{" "}
        (arrêt strict avant paiement) avec vidéo WebM partageable.
      </p>
    </div>
  );
}

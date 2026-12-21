"use client";

import React, { useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Send,
  ShieldAlert,
  Sparkles,
  Wrench,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { CspOverview } from "@/lib/types";

export function CspOnboardingChecklist({
  overview,
  sendingTest,
  onSendTestViolation,
  onOpenCollectorTab,
  onOpenPatchTab,
}: {
  overview: CspOverview;
  sendingTest: boolean;
  onSendTestViolation: () => Promise<void>;
  onOpenCollectorTab: () => void;
  onOpenPatchTab: () => void;
}): React.ReactElement {
  const [copiedHeader, setCopiedHeader] = useState(false);

  const reportOnlyHeader = `Content-Security-Policy-Report-Only: default-src 'self'; report-uri ${overview.collector_url}; report-to csp-endpoint`;

  async function handleCopyHeader(): Promise<void> {
    try {
      await navigator.clipboard.writeText(reportOnlyHeader);
      setCopiedHeader(true);
      setTimeout(() => setCopiedHeader(false), 2000);
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  }

  return (
    <Card className="border-[#83f0bd]/30 bg-[#0d1f1b]/60">
      <CardHeader>
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <CardTitle className="flex items-center gap-2 text-base text-[#e5fff1]">
              <Sparkles className="h-4 w-4 text-[#83f0bd]" />
              Démarrage guidé en 3 étapes (0 rapport reçu pour l&apos;instant)
            </CardTitle>
            <p className="mt-1 text-xs text-[#9bb0a7]">
              Testez immédiatement votre collecteur CSP sans attendre le trafic
              production.
            </p>
          </div>
          <Button
            type="button"
            variant="primary"
            size="sm"
            disabled={sendingTest}
            onClick={() => void onSendTestViolation()}
          >
            <Send className="h-3.5 w-3.5" />
            {sendingTest
              ? "Envoi en cours…"
              : "Envoyer une violation CSP de test"}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="grid gap-3 md:grid-cols-3">
        <div className="rounded-xl border border-white/10 bg-white/[0.025] p-3.5">
          <div className="text-xs font-bold text-[#83f0bd]">
            1. Copier l&apos;en-tête Report-Only
          </div>
          <p className="mt-1 text-xs text-[#b5c7be]">
            Déployez cet en-tête non bloquant sur votre proxy Cloudflare,
            Hydrogen, Vercel ou Netlify.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void handleCopyHeader()}
            >
              {copiedHeader ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#83f0bd]" /> Copié
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copier l&apos;en-tête
                </>
              )}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={onOpenCollectorTab}
            >
              Voir les snippets
            </Button>
          </div>
        </div>

        <div className="rounded-xl border border-white/10 bg-white/[0.025] p-3.5">
          <div className="text-xs font-bold text-[#83f0bd]">
            2. Envoyer une violation test
          </div>
          <p className="mt-1 text-xs text-[#b5c7be]">
            Vérifiez en un clic la réception, le regroupement par empreinte et
            le nettoyage des paramètres sensibles.
          </p>
          <div className="mt-3">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={sendingTest}
              onClick={() => void onSendTestViolation()}
            >
              <Send className="h-3.5 w-3.5" />
              {sendingTest ? "Envoi…" : "Tester maintenant"}
            </Button>
          </div>
        </div>

        <div className="rounded-xl border border-white/10 bg-white/[0.025] p-3.5">
          <div className="text-xs font-bold text-[#83f0bd]">
            3. Trier &amp; générer un patch
          </div>
          <p className="mt-1 text-xs text-[#b5c7be]">
            Classez vos violations par statut et générez un diff CSP minimal
            prêt pour vos Pull Requests.
          </p>
          <div className="mt-3">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={onOpenPatchTab}
            >
              <Wrench className="h-3.5 w-3.5" />
              Ouvrir Patch PR
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function CspCredentialsExplainer(): React.ReactElement {
  return (
    <div className="grid gap-3 rounded-[16px] border border-[#bde2d8]/12 bg-white/[0.02] p-4 text-xs md:grid-cols-3">
      <div className="flex items-start gap-2.5">
        <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-[#83f0bd]" />
        <div>
          <div className="font-semibold text-[#eef5f1]">
            1. Session utilisateur
          </div>
          <p className="mt-0.5 text-[#9bb0a7]">
            Votre connexion Email / cookie sécurisé HttpOnly pour consulter et
            trier votre espace ScriptSentinel.
          </p>
        </div>
      </div>
      <div className="flex items-start gap-2.5">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#83f0bd]" />
        <div>
          <div className="font-semibold text-[#eef5f1]">
            2. URL publique du collecteur CSP
          </div>
          <p className="mt-0.5 text-[#9bb0a7]">
            Endpoint public <code>report-uri</code> / <code>report-to</code> à
            insérer dans vos en-têtes HTTP (sans droits d&apos;administration).
          </p>
        </div>
      </div>
      <div className="flex items-start gap-2.5">
        <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-[#83f0bd]" />
        <div>
          <div className="font-semibold text-[#eef5f1]">
            3. Token CI GitHub (<code>ci:pr_check</code>)
          </div>
          <p className="mt-0.5 text-[#9bb0a7]">
            Clé API restreinte créée dans{" "}
            <strong className="text-[#dce8e1]">Paramètres → Clés API</strong>{" "}
            uniquement pour valider les diffs CSP en Pull Request.
          </p>
        </div>
      </div>
    </div>
  );
}

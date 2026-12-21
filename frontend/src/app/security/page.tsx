import React from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Database,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  Server,
  ShieldCheck,
} from "lucide-react";

export const metadata = {
  title: "Sécurité, Architecture & RGPD — ScriptSentinel",
  description:
    "Approche zero-footprint Shopify, arrêt strict avant paiement, anti-SSRF, chiffrement AES-256-GCM au repos et conformité RGPD/ePrivacy.",
};

const PILLARS = [
  {
    icon: EyeOff,
    title: "Approche Zero-Footprint (aucun script installé)",
    points: [
      "Aucun fichier Liquid, aucun script JS et aucune application Shopify Admin API ne sont installés sur votre boutique.",
      "Les parcours synthétiques s'exécutent depuis des navigateurs Chromium isolés et éphémères, comme un visiteur public classique.",
      "Aucun impact sur le LCP, l'INP ou la bande passante de vos acheteurs réels.",
    ],
  },
  {
    icon: Lock,
    title: "Arrêt strict avant paiement (zéro transaction)",
    points: [
      "Le robot parcourt Accueil → Produit → Ajout panier → Accès Checkout puis s'arrête immédiatement dès l'arrivée sur l'URL de paiement.",
      "Aucune coordonnée bancaire, aucun paiement test, aucune commande fictive et aucun compte client réel ne sont jamais soumis.",
      "Protection intégrée contre les faux positifs : les boutiques `/password` ou protégées par un défi anti-bot sont isolées proprement.",
    ],
  },
  {
    icon: ShieldCheck,
    title: "Défense Anti-SSRF multi-couches",
    points: [
      "Validation stricte HTTPS uniquement sur toutes les URLs saisies (boutiques, webhooks d'alerte, logos agence).",
      "Résolution DNS préalable et blocage systématique des IP privées, loopback, link-local et métadonnées cloud (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, IPv6 privés).",
      "Double protection contre le DNS rebinding via proxy SSRF dédié sur chaque contexte Playwright et chaque redirection HTTP.",
    ],
  },
  {
    icon: KeyRound,
    title: "Chiffrement au repos & authentification sécurisée",
    points: [
      "Secrets sensibles (webhooks Slack, Teams, secrets HMAC, tokens CSP) chiffrés au repos en AES-256-GCM (`v2:`) avec dérivation HKDF-SHA256 et masqués à la lecture.",
      "Sessions utilisateur par cookie `HttpOnly; SameSite=Lax; Secure` stockées sous forme de condensats SHA-256 révocables, avec mots de passe PBKDF2-HMAC-SHA256 (600 000 itérations).",
      "Clés API dédiées CI (`ci:pr_check`) restreintes au seul endpoint de contrôle Pull Request et rotatables sans interrompre l'espace client.",
    ],
  },
  {
    icon: Database,
    title: "Rétention maîtrisée des preuves vidéo & données",
    points: [
      "En mode surveillance continue, les vidéos `.webm` des runs sains sont purgées automatiquement ; seules les preuves d'incidents sont conservées sur un bucket privé R2/S3 (accès exclusif par URL signée 15 min).",
      "Durées de rétention par offre : 7 jours (Free / audit public), 14 jours (Starter), 30 jours (Professional) et 90 jours (Agency).",
      "Pour le module CSP Headless (Bêta), tous les paramètres `?query`, fragments `#hash` et identifiants numériques (`/orders/12345` → `/orders/:id`) sont retirés avant stockage.",
    ],
  },
  {
    icon: Server,
    title: "Conformité RGPD & ePrivacy",
    points: [
      "Aucune empreinte navigateur intrusive (zéro fingerprinting WebGL, Canvas ou GPU) : la protection anti-abus de l'audit gratuit repose uniquement sur Cloudflare Turnstile, le rate-limiting IP et un cookie technique minimal.",
      "Minimisation stricte des données : aucune donnée personnelle de vos acheteurs Shopify n'est collectée ou traitée.",
      "Suppression de compte, révocation immédiate des sessions d'équipe et export des données disponibles sur simple demande.",
    ],
  },
] as const;

export default function SecurityTrustPage(): React.ReactElement {
  return (
    <div className="mx-auto max-w-5xl space-y-6 pb-12">
      <header className="ss-alert-panel p-6 sm:p-8">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-[0.8px] text-[#83f0bd]">
          <ShieldCheck className="h-4 w-4" />
          Trust Center • Sécurité &amp; RGPD
        </div>
        <h1 className="mt-3 font-display text-3xl font-bold tracking-[-0.04em] text-[#f3f4fa] sm:text-4xl">
          Sécurité, confidentialité et architecture Zero-Footprint
        </h1>
        <p className="mt-3 max-w-3xl text-sm leading-relaxed text-[#b5c7be]">
          ScriptSentinel est conçu pour auditer et surveiller vos boutiques
          Shopify sans jamais accéder à votre back-office, sans injecter de
          script sur votre thème et sans jamais soumettre de paiement.
        </p>
        <div className="mt-5 flex flex-wrap gap-3">
          <Link
            href="/"
            className="ss-btn-quiet inline-flex min-h-[40px] items-center rounded-[12px] px-4 text-xs font-semibold"
          >
            ← Retour à l&apos;accueil
          </Link>
          <Link
            href="/dashboard"
            className="ss-glass ss-btn-primary inline-flex min-h-[40px] items-center rounded-[12px] px-4 text-xs font-bold"
          >
            Ouvrir mon espace client
          </Link>
        </div>
      </header>

      <section
        aria-label="Engagements de sécurité"
        className="grid gap-4 md:grid-cols-2"
      >
        {PILLARS.map((pillar) => {
          const Icon = pillar.icon;
          return (
            <article key={pillar.title} className="ss-panel p-5 sm:p-6">
              <div className="flex items-center gap-2.5">
                <span className="grid h-9 w-9 shrink-0 place-items-center rounded-[11px] border border-[#83f0bd]/25 bg-[#45d6a0]/12 text-[#83f0bd]">
                  <Icon className="h-4 w-4" />
                </span>
                <h2 className="font-display text-base font-bold text-[#eef5f1]">
                  {pillar.title}
                </h2>
              </div>
              <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-[#b5c7be]">
                {pillar.points.map((point) => (
                  <li key={point} className="flex items-start gap-2">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#83f0bd]" />
                    <span>{point}</span>
                  </li>
                ))}
              </ul>
            </article>
          );
        })}
      </section>

      <section
        aria-label="Contact sécurité et divulgation responsable"
        className="ss-panel p-6"
      >
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <h2 className="font-display text-lg font-bold text-[#eef5f1]">
              Contact Sécurité, DPA &amp; divulgation responsable
            </h2>
            <p className="mt-1.5 max-w-2xl text-xs leading-relaxed text-[#b5c7be]">
              Pour toute question RGPD, demande d&apos;accord de traitement des
              données (DPA) pour votre agence ou signalement de vulnérabilité,
              contactez directement notre équipe sécurité. Réponse sous 24 h
              ouvrées.
            </p>
          </div>
          <a
            href="mailto:security@scriptsentinel.io"
            className="ss-glass ss-btn-primary inline-flex min-h-[42px] shrink-0 items-center gap-2 rounded-[12px] px-4 text-xs font-bold"
          >
            <Mail className="h-4 w-4" />
            security@scriptsentinel.io
          </a>
        </div>
      </section>
    </div>
  );
}

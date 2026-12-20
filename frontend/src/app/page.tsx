import React from "react";
import Link from "next/link";
import {
  CalendarClock,
  Check,
  Eye,
  FileCode2,
  Lock,
  Monitor,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Video,
} from "lucide-react";
import { InstantAuditForm } from "@/components/instant-audit-form";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const PLANS = [
  {
    name: "Starter",
    price: "39 €",
    cadence: "Toutes les 6 heures",
    stores: "1 boutique Shopify",
    highlight: false,
    href: "/dashboard?plan=starter",
    features: [
      "150 runs/mois : parcours dual-viewport Mobile (390×844) & Desktop (1280×800)",
      "Détection Checkout Hijacking + consensus anti-faux-positif",
      "Audit Script Tags échéance 1er mars 2027 (58+ apps)",
      "Preuve vidéo WebM (rétention 14 jours) & alertes Email / Slack",
    ],
  },
  {
    name: "Professional",
    price: "89 €",
    cadence: "Toutes les 1 heure",
    stores: "Jusqu'à 5 boutiques",
    highlight: true,
    href: "/dashboard?plan=professional",
    features: [
      "4 000 runs/mois : parcours dual-viewport toutes les heures",
      "Diff d'intégrité SHA-256 des scripts tiers",
      "Comparateur visuel local SSIM (0 coût IA sur run sain)",
      "Diagnostic IA événementiel, preuve vidéo WebM (30 jours) & alertes Slack",
    ],
  },
  {
    name: "Agency",
    price: "229 €",
    cadence: "Toutes les 15 minutes",
    stores: "Jusqu'à 25 boutiques clientes",
    highlight: false,
    href: "/dashboard?plan=agency",
    features: [
      "75 000 runs/mois : centre de contrôle multi-boutiques Agence",
      "Export PDF client co-brandé (conformité Mars 2027)",
      "Cadence 15 minutes + détection mutations SHA-256 & SSIM",
      "Preuve vidéo WebM (rétention 90 jours) & webhooks Slack dédiés",
    ],
  },
];

const MIGRATION_APPS = [
  "Klaviyo",
  "Judge.me",
  "Gorgias",
  "Yotpo",
  "Trustpilot",
  "Weglot",
  "Recharge",
  "Loox",
  "Smile.io",
  "Reviews.io",
];

export default function LandingPage(): React.ReactElement {
  return (
    <div className="-mt-14">
      {/* Hero — Sky & Cloud Atmospheric Gradient */}
      <section className="bg-wren-hero pt-32 pb-20 sm:pt-40 sm:pb-28">
        <div className="mx-auto flex max-w-5xl flex-col items-center px-4 text-center sm:px-6 lg:px-8">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-white/80 bg-white/65 px-4 py-1.5 text-xs font-medium text-[#2d354c] shadow-sm backdrop-blur-md">
            <span className="h-2 w-2 rounded-full bg-indigo-500" />
            Échéance Shopify Script Tags : 1er mars 2027 • Zéro script installé
          </div>

          <h1 className="max-w-3xl font-serif text-5xl font-normal leading-[1.06] tracking-tight text-[#12141c] sm:text-6xl lg:text-[4.25rem]">
            Protégez votre Checkout Shopify, en toute sérénité.
          </h1>

          <p className="mt-6 max-w-xl text-base leading-relaxed text-[#3f475e] sm:text-lg">
            ScriptSentinel simule un vrai acheteur sur mobile et desktop pour
            bloquer le <strong>Checkout Hijacking</strong>, détecter les{" "}
            <strong>mutations SHA-256</strong> et recenser vos{" "}
            <strong>Script Tags dépréciés en mars 2027</strong>.
          </p>

          <div id="audit-gratuit" className="mt-9 flex w-full justify-center">
            <InstantAuditForm />
          </div>

          {/* Floating Browser / Audit Window Preview */}
          <div className="mt-14 w-full max-w-4xl">
            <div className="mb-4 inline-flex items-center gap-1 rounded-full border border-white/80 bg-white/65 p-1 text-xs font-medium text-[#4a5268] shadow-sm backdrop-blur-md">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-white px-3.5 py-1 text-[#12141c] shadow-sm">
                <Smartphone className="h-3.5 w-3.5 text-indigo-500" />
                Mobile 390×844
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-1">
                <Monitor className="h-3.5 w-3.5" />
                Desktop 1280×800
              </span>
              <span className="hidden items-center gap-1.5 rounded-full px-3.5 py-1 sm:inline-flex">
                <Video className="h-3.5 w-3.5" />
                Replay WebM
              </span>
            </div>

            <div className="overflow-hidden rounded-[2rem] border border-white/90 bg-white/85 p-3 shadow-float backdrop-blur-xl sm:p-4">
              <div className="grid gap-3 rounded-[1.5rem] border border-slate-200/70 bg-white p-4 text-left sm:grid-cols-12 sm:p-6">
                {/* Left Sidebar Mock */}
                <div className="space-y-2 rounded-2xl bg-indigo-50/60 p-4 sm:col-span-4">
                  <div className="flex items-center gap-1.5 pb-2">
                    <span className="h-2.5 w-2.5 rounded-full bg-rose-300" />
                    <span className="h-2.5 w-2.5 rounded-full bg-amber-300" />
                    <span className="h-2.5 w-2.5 rounded-full bg-emerald-300" />
                  </div>
                  <div className="rounded-xl bg-white/90 px-3 py-2 text-xs font-medium text-[#12141c] shadow-sm">
                    1. Accueil • 380 ms
                  </div>
                  <div className="rounded-xl bg-white/65 px-3 py-2 text-xs text-[#5b6275]">
                    2. Page Produit • 510 ms
                  </div>
                  <div className="rounded-xl bg-white/65 px-3 py-2 text-xs text-[#5b6275]">
                    3. Ajout Panier • 420 ms
                  </div>
                  <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/80 px-3 py-2 text-xs font-medium text-emerald-800">
                    4. Clic Checkout • Whitelist OK
                  </div>
                </div>

                {/* Main Telemetry Mock */}
                <div className="flex flex-col justify-between space-y-4 sm:col-span-8 sm:pl-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                    <div>
                      <div className="text-[11px] uppercase tracking-wider text-slate-400">
                        Rapport synthétique Zero-Footprint
                      </div>
                      <div className="font-serif text-2xl text-[#12141c]">
                        maison-lumiere.fr
                      </div>
                    </div>
                    <Badge tone="success">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Whitelist Shopify OK
                    </Badge>
                  </div>

                  <div className="grid grid-cols-3 gap-2.5">
                    <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                      <div className="text-[11px] text-[#5b6275]">
                        Checkout Hijack
                      </div>
                      <div className="mt-1 text-sm font-semibold text-emerald-700">
                        0 alerte
                      </div>
                    </div>
                    <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                      <div className="text-[11px] text-[#5b6275]">
                        Script Tags 2027
                      </div>
                      <div className="mt-1 text-sm font-semibold text-amber-700">
                        2 apps à migrer
                      </div>
                    </div>
                    <div className="rounded-2xl border border-slate-100 bg-slate-50/80 p-3">
                      <div className="text-[11px] text-[#5b6275]">
                        SSIM Mobile
                      </div>
                      <div className="mt-1 text-sm font-semibold text-[#12141c]">
                        99.4 %
                      </div>
                    </div>
                  </div>

                  <div className="rounded-2xl border border-indigo-100 bg-indigo-50/40 px-4 py-3 text-xs text-[#4a5268]">
                    <span className="font-semibold text-[#12141c]">
                      Consensus double-contexte :
                    </span>{" "}
                    chaque anomalie est re-testée dans un navigateur Chromium
                    vierge avant d&apos;envoyer une alerte Slack ou Email.
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Editorial 2-column Value Statement */}
      <section className="mx-auto max-w-6xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="grid items-start gap-12 lg:grid-cols-12">
          <div className="lg:col-span-6">
            <h2 className="font-serif text-3xl font-normal leading-tight text-[#12141c] sm:text-4xl">
              La plupart des outils alourdissent votre thème. ScriptSentinel
              veille depuis l&apos;extérieur.
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-[#5b6275]">
              Zéro faux positif grâce au re-test par consensus dans un contexte
              Chromium vierge, sans jamais injecter la moindre ligne de
              JavaScript sur votre boutique.
            </p>
          </div>

          <div className="space-y-6 lg:col-span-6 lg:pl-8">
            <div className="flex items-start gap-3.5">
              <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full bg-indigo-400" />
              <div>
                <h3 className="text-sm font-semibold text-[#12141c]">
                  Anti-Checkout Hijacking
                </h3>
                <p className="mt-1 text-sm text-[#5b6275]">
                  Vérification stricte de chaque redirection après clic sur
                  Checkout contre la liste blanche officielle (
                  <code>*.myshopify.com</code>,{" "}
                  <code>checkout.shopify.com</code>, <code>shop.app</code>).
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3.5">
              <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full bg-emerald-400" />
              <div>
                <h3 className="text-sm font-semibold text-[#12141c]">
                  Audit Script Tags 1er Mars 2027
                </h3>
                <p className="mt-1 text-sm text-[#5b6275]">
                  Détection automatique des injections{" "}
                  <code>?shop=…myshopify.com</code> et cartographie vers 58+
                  applications Shopify avec plan de migration Theme App
                  Extensions.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3.5">
              <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full bg-amber-400" />
              <div>
                <h3 className="text-sm font-semibold text-[#12141c]">
                  SHA-256, SSIM &amp; Preuve WebM
                </h3>
                <p className="mt-1 text-sm text-[#5b6275]">
                  Empreinte cryptographique des scripts tiers, diff visuel local
                  SSIM, erreurs JS silencieuses (<code>pageerror</code>) et
                  replay vidéo partageable.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Atmospheric Sky Feature Showcase Banner */}
      <section className="mx-auto max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
        <div className="bg-wren-sky-card overflow-hidden rounded-[2.5rem] p-8 shadow-soft sm:p-12 lg:p-16">
          <div className="grid items-center gap-10 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-5">
              <h2 className="font-serif text-3xl font-normal leading-tight text-[#12141c] sm:text-4xl">
                Conçu pour les équipes e-commerce et agences exigeantes.
              </h2>
              <p className="text-sm leading-relaxed text-[#37415c]">
                Chaque exécution inspecte vos parcours mobile et desktop,
                archive les preuves en cas d&apos;incident et génère un rapport
                PDF client co-brandé.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-3 lg:col-span-7">
              <div className="glass-panel rounded-3xl p-5">
                <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-2xl bg-rose-50 text-rose-600">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div className="text-sm font-semibold text-[#12141c]">
                  Hijacking bloqué
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#5b6275]">
                  Alerte critique immédiate dès qu&apos;un script tiers détourne
                  le clic Checkout.
                </p>
              </div>

              <div className="glass-panel rounded-3xl p-5">
                <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-2xl bg-amber-50 text-amber-700">
                  <CalendarClock className="h-5 w-5" />
                </div>
                <div className="text-sm font-semibold text-[#12141c]">
                  Conformité 2027
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#5b6275]">
                  Inventaire dédupliqué de vos apps legacy avant la coupure du
                  1er mars 2027.
                </p>
              </div>

              <div className="glass-panel rounded-3xl p-5">
                <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-2xl bg-indigo-50 text-indigo-600">
                  <FileCode2 className="h-5 w-5" />
                </div>
                <div className="text-sm font-semibold text-[#12141c]">
                  Intégrité SHA-256
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#5b6275]">
                  Surveillance supply-chain des scripts tiers, 404/410 et
                  doublons jQuery.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4-Column Calm Technical Strip */}
      <section className="mx-auto max-w-6xl px-4 py-16 sm:px-6 lg:px-8">
        <div className="grid gap-8 border-t border-slate-200/80 pt-10 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-2">
            <Smartphone className="h-4 w-4 text-[#5b6275]" />
            <div className="text-sm font-semibold text-[#12141c]">
              Double Viewport
            </div>
            <p className="text-xs leading-relaxed text-[#5b6275]">
              Parcours réel exécuté en 390×844 Mobile et 1280×800 Desktop sur
              Chromium.
            </p>
          </div>
          <div className="space-y-2">
            <Lock className="h-4 w-4 text-[#5b6275]" />
            <div className="text-sm font-semibold text-[#12141c]">
              Arrêt Avant Paiement
            </div>
            <p className="text-xs leading-relaxed text-[#5b6275]">
              Vérification complète jusqu&apos;à la redirection Checkout sans
              aucune commande fantôme.
            </p>
          </div>
          <div className="space-y-2">
            <Eye className="h-4 w-4 text-[#5b6275]" />
            <div className="text-sm font-semibold text-[#12141c]">
              Isolation Intelligente
            </div>
            <p className="text-xs leading-relaxed text-[#5b6275]">
              Les boutiques <code>/password</code> et défis Cloudflare sont
              isolés sans fausse alerte.
            </p>
          </div>
          <div className="space-y-2">
            <Video className="h-4 w-4 text-[#5b6275]" />
            <div className="text-sm font-semibold text-[#12141c]">
              Preuve /audit/[token]
            </div>
            <p className="text-xs leading-relaxed text-[#5b6275]">
              Rapport public partageable avec replay vidéo WebM hébergé sans
              frais d&apos;egress.
            </p>
          </div>
        </div>
      </section>

      {/* Lavender-to-Peach Migration Banner (Wren "Time to migrate" style) */}
      <section className="mx-auto max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
        <div className="bg-wren-lavender overflow-hidden rounded-[2.5rem] p-8 shadow-soft sm:p-12 lg:p-16">
          <div className="grid items-center gap-10 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-5">
              <h2 className="font-serif text-3xl font-normal leading-tight text-[#12141c] sm:text-4xl">
                L&apos;échéance du 1er mars 2027 approche.
              </h2>
              <p className="text-sm leading-relaxed text-[#3f455c]">
                Shopify déprécie les Script Tags legacy. ScriptSentinel détecte
                instantanément les apps encore injectées via{" "}
                <code>?shop=</code> et vous fournit un rapport PDF prêt à
                envoyer à vos clients ou équipes techniques.
              </p>
              <div className="pt-2">
                <Link
                  href="/#audit-gratuit"
                  className="inline-flex h-11 items-center justify-center rounded-full bg-[#12141c] px-6 text-sm font-medium text-white shadow-sm transition-all hover:bg-[#242838]"
                >
                  Lancer l&apos;audit gratuit
                </Link>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-2.5 lg:col-span-7 lg:justify-end">
              {MIGRATION_APPS.map((app) => (
                <span
                  key={app}
                  className="rounded-full border border-white/90 bg-white/80 px-4 py-2 text-xs font-medium text-[#12141c] shadow-sm backdrop-blur-md"
                >
                  {app}
                </span>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Pricing */}
      <section className="mx-auto max-w-6xl px-4 pt-20 pb-8 sm:px-6 lg:px-8">
        <div className="mb-14 text-center">
          <h2 className="font-serif text-4xl font-normal text-[#12141c] sm:text-5xl">
            Tarification simple, sans surprise.
          </h2>
          <p className="mt-3 text-sm text-[#5b6275] sm:text-base">
            Surveillance continue 24/7 avec re-test par consensus et alertes
            Email + Slack.
          </p>
        </div>

        <div className="grid gap-6 lg:grid-cols-3">
          {PLANS.map((plan) => (
            <Card
              key={plan.name}
              className={
                plan.highlight
                  ? "relative border-indigo-200 bg-gradient-to-b from-indigo-50/50 via-white to-white ring-1 ring-indigo-300/60"
                  : "border-slate-200/80"
              }
            >
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="font-serif text-2xl font-normal">
                    {plan.name}
                  </CardTitle>
                  {plan.highlight ? (
                    <Badge tone="info">Populaire</Badge>
                  ) : null}
                </div>
                <div className="mt-3 flex items-baseline gap-1">
                  <span className="font-serif text-4xl font-normal text-[#12141c]">
                    {plan.price}
                  </span>
                  <span className="text-xs text-[#5b6275]">/ mois HT</span>
                </div>
                <CardDescription className="pt-1 font-medium text-[#3f475e]">
                  {plan.stores} • {plan.cadence}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-5">
                <ul className="space-y-3 text-sm text-[#5b6275]">
                  {plan.features.map((feat) => (
                    <li key={feat} className="flex items-start gap-2.5">
                      <Check className="mt-0.5 h-4 w-4 shrink-0 text-indigo-500" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
                <Link
                  href={plan.href}
                  className={`mt-4 inline-flex h-11 w-full items-center justify-center rounded-full px-5 text-sm font-medium transition-all ${
                    plan.highlight
                      ? "bg-[#12141c] text-white shadow-sm hover:bg-[#242838]"
                      : "border border-slate-200 bg-white text-[#12141c] hover:bg-slate-50"
                  }`}
                >
                  Choisir {plan.name}
                </Link>
              </CardContent>
            </Card>
          ))}
        </div>
      </section>
    </div>
  );
}

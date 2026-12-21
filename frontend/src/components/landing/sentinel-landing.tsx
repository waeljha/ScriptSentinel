"use client";

import React, { useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  BarChart3,
  Check,
  Code2,
  Globe,
  Lock,
  Mail,
  Route,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { InstantAuditForm } from "@/components/instant-audit-form";
import { RecentAuditsStrip } from "@/components/recent-audits-strip";
import { useWorkspace } from "@/components/shell/workspace-context";
import { authLogin, authRequestMagicLink } from "@/lib/api";
import { setAuthSession, useApiKey, useAuthSession } from "@/lib/auth-store";
import { useFocusTrap } from "@/lib/use-focus-trap";

const PLANS = [
  {
    name: "Starter",
    price: "39 €",
    cadence: "Toutes les 6 heures",
    stores: "1 boutique Shopify",
    highlight: false,
    href: "/dashboard?plan=starter",
    features: [
      "150 runs/mois : dual-viewport Mobile (390×844) & Desktop (1280×800)",
      "Détection Checkout Hijacking + consensus anti-faux-positif",
      "Audit Script Tags échéance 1er mars 2027 (58+ apps)",
      "Preuve vidéo WebM (14 jours) & alertes Email / Slack",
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
      "Diff d'intégrité SHA-256 des scripts tiers (Magecart)",
      "Comparateur visuel local SSIM (0 coût IA sur run sain)",
      "Diagnostic IA événementiel, preuve WebM (30 j) & Slack",
    ],
  },
  {
    name: "Agency",
    price: "229 €",
    cadence: "1 h par défaut (15 min prioritaire)",
    stores: "Jusqu'à 10 boutiques",
    highlight: false,
    href: "/dashboard?plan=agency",
    features: [
      "10 000 runs/mois : centre de contrôle multi-boutiques Agence",
      "Cadence 1 h par défaut, 15 min activable sur boutiques prioritaires",
      "Export PDF client co-brandé (conformité Mars 2027)",
      "Preuve vidéo WebM (90 jours) & webhooks Slack dédiés",
    ],
  },
];

export function SentinelLanding(): React.ReactElement {
  const router = useRouter();
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isLoggedIn = session.authenticated || Boolean(apiKey);
  const { openNewAuditModal, pushToast } = useWorkspace();

  const tiltRef = useRef<HTMLDivElement | null>(null);
  const [loginOpen, setLoginOpen] = useState(false);
  const [loginMode, setLoginMode] = useState<"password" | "magic">("password");
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loginLoading, setLoginLoading] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loginInfo, setLoginInfo] = useState<string | null>(null);

  const loginDialogRef = useFocusTrap<HTMLDivElement>(
    loginOpen,
    () => setLoginOpen(false),
    !loginLoading
  );

  function handleTiltMove(event: React.PointerEvent<HTMLDivElement>): void {
    const el = tiltRef.current;
    if (!el || event.pointerType === "touch" || window.innerWidth < 760) return;
    const rect = el.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width - 0.5;
    const y = (event.clientY - rect.top) / rect.height - 0.5;
    el.style.transform = `rotateY(${-7 + x * 5}deg) rotateX(${2 - y * 4}deg)`;
  }

  function handleTiltLeave(): void {
    if (tiltRef.current) {
      tiltRef.current.style.transform = "";
    }
  }

  async function handleLoginSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setLoginError(null);
    setLoginInfo(null);
    const trimmedEmail = loginEmail.trim();
    if (!trimmedEmail) {
      setLoginError("Veuillez saisir votre adresse email.");
      return;
    }
    setLoginLoading(true);
    try {
      if (loginMode === "magic") {
        const res = await authRequestMagicLink(trimmedEmail);
        setLoginInfo(res.detail);
      } else {
        const authRes = await authLogin({
          email: trimmedEmail,
          password: loginPassword,
        });
        setAuthSession(authRes);
        setLoginOpen(false);
        pushToast("Connexion réussie · ouverture de votre espace ScriptSentinel.");
        router.push("/dashboard");
      }
    } catch (err) {
      setLoginError(
        err instanceof Error ? err.message : "Email ou mot de passe invalide."
      );
    } finally {
      setLoginLoading(false);
    }
  }

  return (
    <div id="top" className="min-h-screen overflow-x-clip text-[#eef5f1]">
      {/* Sticky Topbar matching scriptsentinel-intro.html */}
      <header className="ss-topbar sticky top-0 z-20">
        <div className="mx-auto flex min-h-[76px] w-[min(1190px,calc(100%-32px))] items-center justify-between gap-6 sm:w-[min(1190px,calc(100%-48px))]">
          <a
            href="#top"
            aria-label="ScriptSentinel, accueil"
            className="flex items-center gap-2.5 whitespace-nowrap"
          >
            <span className="ss-brand-mark grid h-9 w-9 place-items-center rounded-[13px]">
              <ShieldCheck className="h-[19px] w-[19px]" />
            </span>
            <span className="font-display text-[15px] font-extrabold tracking-[-0.04em] text-[#83f0bd]">
              ScriptSentinel
            </span>
          </a>

          <nav
            aria-label="Navigation principale"
            className="hidden items-center gap-8 text-xs font-semibold text-[#9baaa4] md:flex"
          >
            <a
              href="#fonctionnalites"
              className="transition-colors hover:text-[#e7fff3]"
            >
              Fonctionnalités
            </a>
            <a
              href="#surveillance"
              className="transition-colors hover:text-[#e7fff3]"
            >
              Surveillance
            </a>
            <a
              href="#tarifs"
              className="transition-colors hover:text-[#e7fff3]"
            >
              Tarifs
            </a>
            <a
              href="#questions"
              className="transition-colors hover:text-[#e7fff3]"
            >
              Questions
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            {isLoggedIn ? (
              <Link
                href="/dashboard"
                className="ss-btn-quiet inline-flex min-h-[42px] items-center justify-center rounded-[13px] px-3.5 text-xs font-bold sm:px-4"
              >
                Mon espace
              </Link>
            ) : (
              <button
                type="button"
                onClick={() => setLoginOpen(true)}
                className="ss-btn-quiet inline-flex min-h-[42px] items-center justify-center rounded-[13px] px-3.5 text-xs font-bold sm:px-4"
              >
                Se connecter
              </button>
            )}
            <button
              type="button"
              onClick={() => openNewAuditModal()}
              className="ss-glass ss-btn-primary inline-flex min-h-[42px] items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold"
            >
              <span>Voir la démo</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main>
        {/* Hero Section */}
        <section className="mx-auto grid min-h-[620px] w-[min(1190px,calc(100%-32px))] items-center gap-10 py-14 sm:w-[min(1190px,calc(100%-48px))] lg:grid-cols-[0.91fr_1.09fr] lg:gap-9 lg:py-16">
          <div className="ss-pane-enter relative z-10">
            <div className="flex items-center gap-2.5 text-xs font-semibold text-[#a9d8c3]">
              <span className="ss-live-dot" />
              ScriptSentinel veille sur votre boutique Shopify
            </div>
            <h1 className="mt-5 max-w-[630px] font-display text-[44px] font-bold leading-[0.99] tracking-[-0.055em] text-[#f0f7f2] sm:text-[58px] lg:text-[72px]">
              Votre boutique,
              <br />
              <em className="not-italic text-[#83f0bd]">sous contrôle.</em>
            </h1>
            <p className="mt-4 max-w-[500px] text-sm leading-[1.75] text-[#b2c3bc] sm:text-[15px]">
              Scripts tiers, échéance Shopify Mars 2027 et parcours checkout
              24/7 : détectez les incidents avant vos clients, sans installer de
              script sur votre thème.
            </p>
            <div className="mt-6">
              <InstantAuditForm />
            </div>
            <div className="mt-4 flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => openNewAuditModal()}
                className="ss-btn-quiet inline-flex min-h-[42px] items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold"
              >
                <span>Voir la démo guidée</span>
                <ArrowRight className="h-4 w-4" />
              </button>
              <Link
                href="/audit/demo?store=theoodie.com"
                className="ss-btn-quiet inline-flex min-h-[42px] items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold"
              >
                <Sparkles className="h-3.5 w-3.5 text-[#83f0bd]" />
                <span>Explorer un rapport exemple</span>
              </Link>
            </div>
            <div className="mt-6 flex items-center gap-3 text-xs text-[#9bb0a7]">
              <div className="flex pl-0.5" aria-hidden="true">
                <span className="grid h-6 w-6 place-items-center rounded-full border-2 border-[#0b1111] bg-gradient-to-br from-[#27795d] to-[#172f32] text-[8px] font-extrabold text-[#dcfff0]">
                  SS
                </span>
                <span className="-ml-1.5 grid h-6 w-6 place-items-center rounded-full border-2 border-[#0b1111] bg-gradient-to-br from-[#3b6575] to-[#252c3b] text-[8px] font-extrabold text-[#dcfff0]">
                  OD
                </span>
                <span className="-ml-1.5 grid h-6 w-6 place-items-center rounded-full border-2 border-[#0b1111] bg-gradient-to-br from-[#1f745e] to-[#173634] text-[8px] font-extrabold text-[#dcfff0]">
                  +
                </span>
              </div>
              <span>
                <strong className="text-[#ced9d3]">
                  1 audit Shopify offert pour tester.
                </strong>{" "}
                0 script injecté · arrêt strict avant paiement.
              </span>
            </div>
          </div>

          {/* 3D Tilted Interactive Dashboard Preview */}
          <div
            className="relative min-w-0 [perspective:1000px]"
            aria-label="Aperçu du tableau de bord ScriptSentinel"
          >
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-[12%_4%_1%] rounded-full bg-[radial-gradient(ellipse,rgba(49,220,150,0.19),rgba(22,107,94,0.08)_43%,transparent_72%)] blur-2xl"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-[4%_-4%_-4%] -rotate-[18deg] rounded-full border border-[#62e6b5]/10"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-[12%_-1%_4%] rotate-[25deg] rounded-full border border-[#73c9ec]/10"
            />

            <div
              ref={tiltRef}
              onPointerMove={handleTiltMove}
              onPointerLeave={handleTiltLeave}
              className="ss-glass relative z-10 rounded-[24px] p-3.5 transition-transform duration-500 ease-out md:[transform:rotateY(-7deg)_rotateX(2deg)]"
            >
              <div className="flex items-center justify-between px-1 pb-3 pt-0.5">
                <div className="flex gap-1.5" aria-hidden="true">
                  <i className="h-1.5 w-1.5 rounded-full bg-[#d5e8e0]/25" />
                  <i className="h-1.5 w-1.5 rounded-full bg-[#d5e8e0]/25" />
                  <i className="h-1.5 w-1.5 rounded-full bg-[#d5e8e0]/25" />
                </div>
                <div className="flex items-center gap-1.5 text-[10px] text-[#9cacaa]">
                  <span className="ss-brand-mark grid h-[19px] w-[19px] place-items-center rounded-[7px]">
                    <ShieldCheck className="h-2.5 w-2.5" />
                  </span>
                  ScriptSentinel · Espace client
                </div>
                <div className="inline-flex items-center gap-1.5 text-[9px] font-bold text-[#8ee8bd]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#83f0bd] shadow-[0_0_8px_#83f0bd]" />
                  EN LIGNE
                </div>
              </div>

              <div className="grid min-h-[340px] grid-cols-[96px_minmax(0,1fr)] overflow-hidden rounded-[16px] border border-[#b4e0d2]/12 bg-[linear-gradient(145deg,rgba(9,16,17,0.92),rgba(12,21,23,0.91))] sm:grid-cols-[120px_minmax(0,1fr)]">
                <aside className="border-r border-[#bee0d4]/8 bg-white/[0.012] px-2.5 py-4">
                  <div className="mb-5 flex items-center gap-1.5 text-[9px] font-extrabold text-[#e5f3ed]">
                    <span className="grid h-4 w-4 place-items-center rounded-[5px] border border-[#81f6be]/30 bg-[#49d69b]/15 text-[#8bf0bd]">
                      <ShieldCheck className="h-2.5 w-2.5" />
                    </span>
                    ScriptSentinel
                  </div>
                  <div className="mb-1.5 text-[7px] font-extrabold uppercase tracking-wider text-[#62736c]">
                    Workspace
                  </div>
                  <div className="my-1 flex items-center gap-1.5 rounded-[7px] border border-[#76eeb7]/15 bg-gradient-to-r from-[#44c88b]/18 to-[#3eb7a1]/6 px-1.5 py-1.5 text-[8px] font-semibold text-[#d7ffec]">
                    <BarChart3 className="h-2.5 w-2.5 shrink-0" />
                    Vue globale
                  </div>
                  <div className="my-1 flex items-center gap-1.5 px-1.5 py-1.5 text-[8px] text-[#80918a]">
                    <Code2 className="h-2.5 w-2.5 shrink-0" />
                    Scripts &amp; apps
                  </div>
                  <div className="my-1 flex items-center gap-1.5 px-1.5 py-1.5 text-[8px] text-[#80918a]">
                    <Route className="h-2.5 w-2.5 shrink-0" />
                    Parcours client
                  </div>
                  <div className="mb-1.5 mt-3 text-[7px] font-extrabold uppercase tracking-wider text-[#62736c]">
                    Sécurité
                  </div>
                  <div className="my-1 flex items-center gap-1.5 px-1.5 py-1.5 text-[8px] text-[#80918a]">
                    <Globe className="h-2.5 w-2.5 shrink-0" />
                    AI readiness
                  </div>
                  <div className="my-1 flex items-center gap-1.5 px-1.5 py-1.5 text-[8px] text-[#80918a]">
                    <ShieldCheck className="h-2.5 w-2.5 shrink-0" />
                    Incidents
                  </div>
                </aside>

                <div className="min-w-0 p-3.5 sm:p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[8px] text-[#7f918a]">
                      Espace client / Vue d&apos;ensemble
                    </span>
                    <span className="flex items-center gap-1.5 text-[8px] text-[#acbbb4]">
                      <span className="grid h-4 w-4 place-items-center rounded-full bg-gradient-to-br from-[#477a65] to-[#273943] text-[7px] font-extrabold text-[#e5f1eb]">
                        ML
                      </span>
                      Ma boutique
                    </span>
                  </div>

                  <div className="my-4 flex items-end justify-between gap-2">
                    <div>
                      <div className="font-display text-sm font-bold tracking-tight text-[#eff6f0]">
                        Santé de votre boutique
                      </div>
                      <div className="mt-0.5 text-[8px] text-[#70817b]">
                        Checkout protégé · dual-viewport actif.
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => openNewAuditModal()}
                      className="inline-flex items-center gap-1 rounded-[7px] border border-[#95ffcf]/30 bg-gradient-to-r from-[#a4f9c4] to-[#55d9a1] px-2 py-1 text-[8px] font-extrabold text-[#09251a] transition-transform hover:scale-105"
                    >
                      <Sparkles className="h-2.5 w-2.5" />
                      Nouvel audit
                    </button>
                  </div>

                  <div className="mb-2 grid grid-cols-3 gap-2">
                    <div className="rounded-[9px] border border-[#c2e4d7]/10 bg-white/[0.025] p-2">
                      <span className="block text-[7px] font-bold uppercase text-[#788982]">
                        Score santé
                      </span>
                      <strong className="mt-1 block font-display text-sm text-[#edf5ef]">
                        92
                        <span className="text-[8px] font-normal text-[#789089]">
                          {" "}
                          / 100
                        </span>
                      </strong>
                      <small className="mt-0.5 block text-[7px] text-[#65dba5]">
                        ↗ Whitelist OK
                      </small>
                    </div>
                    <div className="rounded-[9px] border border-[#c2e4d7]/10 bg-white/[0.025] p-2">
                      <span className="block text-[7px] font-bold uppercase text-[#788982]">
                        Scripts actifs
                      </span>
                      <strong className="mt-1 block font-display text-sm text-[#edf5ef]">
                        08
                      </strong>
                      <small className="mt-0.5 block text-[7px] text-[#65dba5]">
                        2 migrations 2027
                      </small>
                    </div>
                    <div className="rounded-[9px] border border-[#c2e4d7]/10 bg-white/[0.025] p-2">
                      <span className="block text-[7px] font-bold uppercase text-[#788982]">
                        TTFB mobile
                      </span>
                      <strong className="mt-1 block font-display text-sm text-[#edf5ef]">
                        251
                        <span className="text-[8px] font-normal text-[#789089]">
                          {" "}
                          ms
                        </span>
                      </strong>
                      <small className="mt-0.5 block text-[7px] text-[#65dba5]">
                        stable · 390×844
                      </small>
                    </div>
                  </div>

                  <div className="grid gap-2 sm:grid-cols-[1.15fr_0.85fr]">
                    <div className="rounded-[9px] border border-[#c2e4d7]/10 bg-white/[0.025] p-2.5">
                      <div className="flex items-center justify-between text-[8px] font-bold text-[#dce8e1]">
                        <span>Activité de la boutique</span>
                        <span className="text-[7px] text-[#71e1ad]">
                          7 derniers jours
                        </span>
                      </div>
                      <svg
                        className="mt-2 h-[82px] w-full"
                        viewBox="0 0 330 94"
                        preserveAspectRatio="none"
                        aria-label="Courbe d'activité stable"
                      >
                        <defs>
                          <linearGradient
                            id="introChartFill"
                            x1="0"
                            x2="0"
                            y1="0"
                            y2="1"
                          >
                            <stop
                              offset="0"
                              stopColor="#7ce7af"
                              stopOpacity=".22"
                            />
                            <stop
                              offset="1"
                              stopColor="#7ce7af"
                              stopOpacity="0"
                            />
                          </linearGradient>
                        </defs>
                        <path
                          d="M0 74H330M0 48H330M0 22H330"
                          stroke="#a9c5b5"
                          strokeOpacity=".08"
                          strokeDasharray="3 5"
                        />
                        <path
                          d="M0 68C20 66 27 51 46 55S73 63 91 45 122 39 139 46 164 30 180 34 211 42 228 29 260 27 278 33 310 18 330 21V94H0Z"
                          fill="url(#introChartFill)"
                        />
                        <path
                          d="M0 68C20 66 27 51 46 55S73 63 91 45 122 39 139 46 164 30 180 34 211 42 228 29 260 27 278 33 310 18 330 21"
                          fill="none"
                          stroke="#79e6af"
                          strokeWidth="2"
                        />
                        <circle cx="278" cy="33" r="3" fill="#b9ffd3" />
                      </svg>
                    </div>

                    <div className="hidden rounded-[9px] border border-[#c2e4d7]/10 bg-white/[0.025] p-2.5 sm:block">
                      <div className="flex items-center justify-between text-[8px] font-bold text-[#dce8e1]">
                        <span>Scripts surveillés</span>
                        <span className="text-[7px] text-[#71e1ad]">
                          08 actifs
                        </span>
                      </div>
                      <div className="mt-1 divide-y divide-[#c2e4d7]/8">
                        {[
                          "Shopify · checkout",
                          "Analytics · pixel",
                          "Avis · widgets",
                          "Consentement",
                        ].map((row) => (
                          <div
                            key={row}
                            className="flex items-center gap-1.5 py-2 text-[7px] text-[#9baaa3]"
                          >
                            <span className="h-1.5 w-1.5 rounded-full bg-[#76e3ae] shadow-[0_0_7px_rgba(118,227,174,0.65)]" />
                            <span>{row}</span>
                            <span className="ml-auto rounded-md border border-[#76e3ae]/20 bg-[#4bc18a]/10 px-1.5 py-0.5 text-[6px] font-bold text-[#7ce6b2]">
                              OK
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Floating Glass Chips */}
            <div className="ss-glass absolute -right-2 top-[5%] z-20 hidden items-center gap-2 rounded-[13px] px-3 py-2.5 sm:flex lg:-right-5">
              <span className="grid h-6 w-6 place-items-center rounded-[9px] border border-[#82ecbe]/20 bg-[#41b984]/12 text-[#8bf1bf]">
                <ShieldCheck className="h-3.5 w-3.5" />
              </span>
              <div>
                <div className="text-[10px] font-bold text-[#dce9e2]">
                  Boutique protégée
                </div>
                <div className="text-[9px] text-[#879790]">
                  Dernière vérification · live
                </div>
              </div>
            </div>

            <div className="ss-glass absolute -left-2 bottom-[6%] z-20 hidden items-center gap-2 rounded-[13px] px-3 py-2.5 sm:flex lg:-left-6">
              <span className="grid h-6 w-6 place-items-center rounded-[9px] border border-[#82ecbe]/20 bg-[#41b984]/12 text-[#8bf1bf]">
                <BarChart3 className="h-3.5 w-3.5" />
              </span>
              <div>
                <div className="text-[10px] font-bold text-[#dce9e2]">
                  92 / 100
                </div>
                <div className="text-[9px] text-[#879790]">
                  Score de santé en hausse
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Below-Hero Signal Bar */}
        <section className="mx-auto w-[min(1190px,calc(100%-32px))] pb-14 sm:w-[min(1190px,calc(100%-48px))]">
          <div className="flex flex-col items-start justify-between gap-4 rounded-[16px] border border-[#bde2d8]/10 bg-white/[0.018] px-5 py-4 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2.5 text-xs text-[#7f9089]">
              <span className="ss-live-dot shrink-0" />
              <span>
                <strong className="font-semibold text-[#c9d8d0]">
                  Votre boutique, toujours lisible.
                </strong>{" "}
                Une seule vue pour vos signaux importants.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-5 text-[11px] font-bold tracking-wider text-[#899a93]/80">
              <span>SHOPIFY</span>
              <span>CHECKOUT</span>
              <span>SHA-256</span>
              <span>MARS 2027</span>
              <span>AI READINESS</span>
            </div>
          </div>

          {/* Shows real audits already run on this device, if any */}
          <div className="mt-6">
            <RecentAuditsStrip />
          </div>
        </section>

        {/* Features 3-card Glass Grid */}
        <section id="fonctionnalites" className="py-16 sm:py-20">
          <div className="mx-auto w-[min(1190px,calc(100%-32px))] sm:w-[min(1190px,calc(100%-48px))]">
            <div className="mx-auto mb-10 max-w-[650px] text-center">
              <span className="text-[10px] font-extrabold uppercase tracking-[1.5px] text-[#83f0bd]">
                Clair dès le premier regard
              </span>
              <h2 className="mt-3 font-display text-3xl font-semibold leading-[1.12] tracking-[-0.04em] text-[#edf5ef] sm:text-[42px]">
                Les bons signaux.
                <br />
                Au bon endroit.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-[#9bb0a7]">
                ScriptSentinel transforme les détails techniques de votre
                boutique Shopify en décisions simples pour votre équipe.
              </p>
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              {[
                {
                  icon: Code2,
                  title: "Vos scripts, cartographiés",
                  desc: "Repérez les Script Tags (?shop= avant le 1er mars 2027), les applications tierces et les mutations SHA-256 sur vos pages.",
                  cta: "Analyser mes scripts",
                },
                {
                  icon: ShieldCheck,
                  title: "Les alertes avec contexte",
                  desc: "Détectez le Checkout Hijacking, les erreurs JS et les régressions visuelles SSIM avec diagnostic structuré et plan d'action.",
                  cta: "Tester mon checkout",
                },
                {
                  icon: Route,
                  title: "Le parcours client en vue",
                  desc: "Suivez le parcours réel Mobile (390×844) et Desktop (1280×800) avec preuve vidéo WebM et score AI Readiness.",
                  cta: "Lancer un parcours test",
                },
              ].map((feat) => {
                const Icon = feat.icon;
                return (
                  <article
                    key={feat.title}
                    className="ss-glass group flex min-h-[230px] flex-col justify-between rounded-[19px] p-6 transition-all hover:-translate-y-1 hover:border-[#83f0bd]/30"
                  >
                    <div>
                      <div className="grid h-10 w-10 place-items-center rounded-[13px] border border-[#83f0bd]/20 bg-[linear-gradient(140deg,rgba(72,200,142,0.17),rgba(60,134,137,0.09))] text-[#8cf0be]">
                        <Icon className="h-[18px] w-[18px]" />
                      </div>
                      <h3 className="mt-5 font-display text-base font-bold tracking-tight text-[#e6f0e9]">
                        {feat.title}
                      </h3>
                      <p className="mt-2 text-xs leading-[1.7] text-[#8d9d96]">
                        {feat.desc}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => openNewAuditModal()}
                      className="mt-5 inline-flex items-center gap-1.5 text-[11px] font-bold text-[#91dfb6] transition-colors hover:text-[#e5fff1]"
                    >
                      <span>{feat.cta}</span>
                      <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-1" />
                    </button>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Showcase Section */}
        <section id="surveillance" className="py-12 sm:py-16">
          <div className="mx-auto w-[min(1190px,calc(100%-32px))] sm:w-[min(1190px,calc(100%-48px))]">
            <div className="grid items-center gap-8 rounded-[24px] border border-[#bde2d8]/12 bg-[radial-gradient(ellipse_at_80%_60%,rgba(31,130,94,0.13),transparent_42%),linear-gradient(140deg,rgba(17,26,25,0.78),rgba(11,17,18,0.78))] p-6 sm:p-8 lg:grid-cols-[0.86fr_1.14fr] lg:gap-10">
              <div>
                <span className="text-[10px] font-extrabold uppercase tracking-[1.5px] text-[#83f0bd]">
                  Du premier signal au plan d&apos;action
                </span>
                <h2 className="mt-3 font-display text-3xl font-semibold leading-[1.12] tracking-[-0.04em] text-[#edf5ef] sm:text-[38px]">
                  Voyez le problème. Sachez quoi faire.
                </h2>
                <p className="mt-3 text-xs leading-[1.75] text-[#91a19a] sm:text-sm">
                  Un incident n&apos;est utile que s&apos;il aide à agir.
                  Retrouvez la cause, l&apos;impact sur la boutique et les
                  étapes de résolution dans le même espace.
                </p>
                <ul className="my-6 grid gap-3 text-xs text-[#b5c3bb]">
                  <li className="flex items-center gap-2.5">
                    <Check className="h-4 w-4 shrink-0 text-[#79e6ad]" />
                    Alertes confirmées par consensus double-contexte Chromium
                  </li>
                  <li className="flex items-center gap-2.5">
                    <Check className="h-4 w-4 shrink-0 text-[#79e6ad]" />
                    Inventaire des scripts tiers, SHA-256 et migration Mars 2027
                  </li>
                  <li className="flex items-center gap-2.5">
                    <Check className="h-4 w-4 shrink-0 text-[#79e6ad]" />
                    Preuve vidéo WebM et export PDF client co-brandé
                  </li>
                </ul>
                <button
                  type="button"
                  onClick={() => openNewAuditModal()}
                  className="ss-glass ss-btn-primary inline-flex min-h-[43px] items-center justify-center gap-2 rounded-[13px] px-5 text-xs font-bold"
                >
                  <span>Tester ma boutique maintenant</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>

              <div>
                <div className="rounded-[17px] border border-[#bee4d6]/12 bg-[#070d0e]/65 p-5">
                  <div className="mb-4 flex items-center justify-between">
                    <strong className="text-xs text-[#e1eee6]">
                      Pipeline synthétique · Chromium Dual-Viewport
                    </strong>
                    <span className="text-[10px] text-[#758880]">
                      Arrêt avant paiement
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    {[
                      [
                        "01",
                        "Signal repéré",
                        "Découverte produit, robots.txt et scripts CDP.",
                      ],
                      [
                        "02",
                        "Impact isolé",
                        "Parcours Mobile 390×844 & Desktop 1280×800.",
                      ],
                      [
                        "03",
                        "Cause identifiée",
                        "App Shopify, SHA-256 ou redirection checkout.",
                      ],
                      [
                        "04",
                        "Action prête",
                        "Preuve WebM, diagnostic et étapes correctives.",
                      ],
                    ].map(([num, title, copy]) => (
                      <div
                        key={num}
                        className="rounded-[11px] border border-[#b9e0d2]/10 bg-white/[0.02] p-3"
                      >
                        <span className="grid h-5 w-5 place-items-center rounded-[7px] bg-[#59d294]/15 font-mono text-[9px] font-extrabold text-[#8cf0bd]">
                          {num}
                        </span>
                        <strong className="mt-3 block text-[11px] text-[#d7e4dc]">
                          {title}
                        </strong>
                        <small className="mt-1 block text-[10px] leading-relaxed text-[#76877f]">
                          {copy}
                        </small>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  {[
                    ["24/7", "Veille continue"],
                    ["58+", "Apps Shopify mappées"],
                    ["0 JS", "Script injecté"],
                    ["1 essai", "Gratuit pour tester"],
                  ].map(([val, label]) => (
                    <div
                      key={label}
                      className="rounded-[15px] border border-[#bde2d8]/10 bg-white/[0.018] p-4"
                    >
                      <strong className="font-display text-xl font-bold tracking-tight text-[#eaf5ed]">
                        {val}
                      </strong>
                      <span className="mt-1 block text-[10px] text-[#82948a]">
                        {label}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Pricing Section */}
        <section id="tarifs" className="py-16 sm:py-20">
          <div className="mx-auto w-[min(1190px,calc(100%-32px))] sm:w-[min(1190px,calc(100%-48px))]">
            <div className="mx-auto mb-10 max-w-[650px] text-center">
              <span className="text-[10px] font-extrabold uppercase tracking-[1.5px] text-[#83f0bd]">
                Tarification transparente
              </span>
              <h2 className="mt-3 font-display text-3xl font-semibold leading-[1.12] tracking-[-0.04em] text-[#edf5ef] sm:text-[40px]">
                Surveillance continue 24/7.
              </h2>
              <p className="mt-3 text-sm text-[#92a19b]">
                Commencez par votre audit gratuit de démonstration, puis
                automatisez vos contrôles avec alertes Email + Slack et
                facturation Stripe.
              </p>
            </div>

            <div className="grid gap-4 lg:grid-cols-3">
              {PLANS.map((plan) => (
                <article
                  key={plan.name}
                  className={`flex flex-col justify-between rounded-[22px] p-6 ${
                    plan.highlight
                      ? "ss-alert-panel border-[#83f0bd]/35"
                      : "ss-panel"
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="font-display text-lg font-bold text-[#eef5f1]">
                        {plan.name}
                      </h3>
                      {plan.highlight ? (
                        <span className="rounded-[9px] border border-[#83f0bd]/30 bg-[#2fa67e]/15 px-2.5 py-0.5 text-[10px] font-bold text-[#83f0bd]">
                          Populaire
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-3 flex items-baseline gap-1.5">
                      <span className="font-display text-3xl font-extrabold tracking-tight text-white">
                        {plan.price}
                      </span>
                      <span className="text-xs text-[#91a29c]">/ mois HT</span>
                    </div>
                    <p className="mt-1 text-xs font-medium text-[#b5d6c5]">
                      {plan.stores} • {plan.cadence}
                    </p>
                    <ul className="mt-5 space-y-2.5 text-xs text-[#a5b8af]">
                      {plan.features.map((feat) => (
                        <li key={feat} className="flex items-start gap-2">
                          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#83f0bd]" />
                          <span>{feat}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <Link
                    href={plan.href}
                    className={`mt-6 inline-flex h-10 w-full items-center justify-center rounded-[13px] text-xs font-bold transition-all ${
                      plan.highlight
                        ? "ss-glass ss-btn-primary"
                        : "ss-btn-quiet"
                    }`}
                  >
                    Choisir {plan.name}
                  </Link>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* FAQ Section */}
        <section id="questions" className="py-14 sm:py-16">
          <div className="mx-auto grid w-[min(1190px,calc(100%-32px))] items-start gap-10 sm:w-[min(1190px,calc(100%-48px))] lg:grid-cols-[0.8fr_1.2fr]">
            <div>
              <span className="text-[10px] font-extrabold uppercase tracking-[1.5px] text-[#83f0bd]">
                Questions fréquentes
              </span>
              <h2 className="mt-3 max-w-[400px] font-display text-3xl font-semibold leading-[1.12] tracking-[-0.04em] text-[#edf5ef] sm:text-[38px]">
                Une entrée simple dans votre espace.
              </h2>
              <p className="mt-3 text-xs leading-relaxed text-[#91a19a] sm:text-sm">
                Testez votre vraie boutique Shopify en un clic grâce à votre
                audit offert, sans installer d&apos;application.
              </p>
            </div>

            <div className="grid gap-2.5">
              {[
                {
                  q: "À quoi sert ScriptSentinel ?",
                  a: "ScriptSentinel surveille en continu la santé technique de votre boutique Shopify : Checkout Hijacking, Script Tags legacy (échéance 1er mars 2027), intégrité SHA-256, erreurs JavaScript, AI Readiness et parcours acheteur mobile & desktop.",
                },
                {
                  q: "Est-ce que la démo analyse vraiment mon site Shopify ?",
                  a: "Oui. Vous pouvez consulter nos rapports exemples sans consommer votre essai, puis lancer 1 audit gratuit complet (Mobile 390×844 et Desktop 1280×800) sur votre propre boutique Shopify, avec arrêt strict avant paiement.",
                },
                {
                  q: "Dois-je installer un script ou donner un accès Admin Shopify ?",
                  a: "Non. ScriptSentinel est 100 % Zero-Footprint : aucun code ajouté à votre thème, aucun impact sur vos performances et aucune autorisation OAuth Shopify requise.",
                },
                {
                  q: "Comment surveiller plusieurs boutiques ou relancer des audits ?",
                  a: "Créez un compte depuis l'espace client (/dashboard) avec votre email et mot de passe pour activer la surveillance planifiée 24/7 (toutes les 6 h, 1 h ou 15 min) et recevoir des alertes Email / Slack.",
                },
              ].map((item) => (
                <details
                  key={item.q}
                  className="group rounded-[13px] border border-[#bde2d8]/12 bg-white/[0.018]"
                >
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-4 px-5 py-4 text-xs font-semibold text-[#d7e4dc]">
                    <span>{item.q}</span>
                    <span className="grid h-5 w-5 shrink-0 place-items-center rounded-[7px] bg-[#4ec68b]/12 text-sm text-[#91dfb6] group-open:hidden">
                      +
                    </span>
                    <span className="hidden h-5 w-5 shrink-0 place-items-center rounded-[7px] bg-[#4ec68b]/12 text-sm text-[#91dfb6] group-open:grid">
                      −
                    </span>
                  </summary>
                  <p className="px-5 pb-4 text-xs leading-[1.7] text-[#879891]">
                    {item.a}
                  </p>
                </details>
              ))}
            </div>
          </div>
        </section>

        {/* Closing CTA */}
        <section className="pb-16 pt-6">
          <div className="mx-auto w-[min(1190px,calc(100%-32px))] sm:w-[min(1190px,calc(100%-48px))]">
            <div className="relative overflow-hidden rounded-[23px] border border-[#83f0bd]/18 bg-[radial-gradient(ellipse_at_50%_110%,rgba(44,174,119,0.22),transparent_60%),linear-gradient(130deg,rgba(20,41,33,0.55),rgba(12,22,23,0.68))] px-6 py-12 text-center">
              <div
                aria-hidden="true"
                className="pointer-events-none absolute -top-[150px] left-[calc(50%-180px)] h-[280px] w-[360px] rounded-full border border-[#84f4bd]/10 shadow-[0_0_0_35px_rgba(132,244,189,0.02),0_0_0_70px_rgba(132,244,189,0.015)]"
              />
              <h2 className="relative font-display text-3xl font-semibold tracking-[-0.04em] text-[#edf5ef] sm:text-[40px]">
                Prêt à voir votre boutique autrement ?
              </h2>
              <p className="relative mt-3 text-xs text-[#91a39a] sm:text-sm">
                Entrez votre lien Shopify et lancez votre audit gratuit en moins
                de 30 secondes.
              </p>
              <div className="relative mt-6 flex flex-wrap justify-center gap-3">
                <button
                  type="button"
                  onClick={() => openNewAuditModal()}
                  className="ss-glass ss-btn-primary inline-flex min-h-[44px] items-center justify-center gap-2 rounded-[13px] px-5 text-xs font-bold"
                >
                  <span>Voir la démo (1 audit offert)</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
                <Link
                  href="/dashboard"
                  className="ss-btn-quiet inline-flex min-h-[44px] items-center justify-center rounded-[13px] px-5 text-xs font-bold"
                >
                  Accéder à l&apos;espace client
                </Link>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="pb-10 pt-4">
        <div className="mx-auto flex w-[min(1190px,calc(100%-32px))] flex-col items-start justify-between gap-4 border-t border-[#bde2d8]/10 pt-6 sm:w-[min(1190px,calc(100%-48px))] sm:flex-row sm:items-center">
          <a href="#top" className="flex items-center gap-2">
            <span className="ss-brand-mark grid h-7 w-7 place-items-center rounded-[10px]">
              <ShieldCheck className="h-4 w-4" />
            </span>
            <span className="font-display text-xs font-extrabold text-[#83f0bd]">
              ScriptSentinel
            </span>
          </a>
          <span className="text-xs text-[#9bb0a7]">
            © ScriptSentinel · Surveillance synthétique Shopify Zero-Footprint
          </span>
          <nav
            aria-label="Pied de page"
            className="flex flex-wrap gap-5 text-xs text-[#9bb0a7]"
          >
            <a href="#fonctionnalites" className="hover:text-[#d7eee1]">
              Fonctionnalités
            </a>
            <a href="#tarifs" className="hover:text-[#d7eee1]">
              Tarifs
            </a>
            <a href="#questions" className="hover:text-[#d7eee1]">
              Questions
            </a>
            <Link href="/security" className="hover:text-[#d7eee1]">
              Sécurité &amp; RGPD
            </Link>
            <Link href="/dashboard" className="hover:text-[#d7eee1]">
              Espace client
            </Link>
          </nav>
        </div>
      </footer>

      {/* Real Workspace Login Modal (inspired by scriptsentinel-intro.html) */}
      {loginOpen ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="intro-login-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setLoginOpen(false);
          }}
          className="fixed inset-0 z-50 grid place-items-center bg-[#020708]/75 p-5 backdrop-blur-md"
        >
          <div
            ref={loginDialogRef}
            className="relative w-[min(410px,100%)] rounded-[22px] border border-[#bde2d8]/20 bg-[linear-gradient(145deg,rgba(19,31,29,0.97),rgba(9,16,18,0.98))] p-6 shadow-[0_24px_90px_rgba(0,0,0,0.6)]"
          >
            <button
              type="button"
              onClick={() => setLoginOpen(false)}
              aria-label="Fermer"
              className="absolute right-4 top-4 grid h-8 w-8 place-items-center rounded-[10px] border border-[#bde2d8]/12 bg-white/[0.03] text-[#95a59c] hover:bg-white/[0.08] hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="flex items-center gap-2 text-xs font-extrabold text-[#e5f1e9]">
              <span className="ss-brand-mark grid h-7 w-7 place-items-center rounded-[10px]">
                <ShieldCheck className="h-4 w-4" />
              </span>
              ScriptSentinel
            </div>

            <h2
              id="intro-login-title"
              className="mt-5 font-display text-2xl font-bold tracking-tight text-[#eef5f1]"
            >
              Bienvenue dans votre espace.
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-[#9bb0a7]">
              {loginMode === "magic"
                ? "Recevez un lien de connexion à usage unique par email (valable 15 minutes)."
                : "Connectez-vous avec votre email et mot de passe pour accéder à vos boutiques, alertes et rapports 24/7."}
            </p>

            <form onSubmit={handleLoginSubmit} className="mt-5 space-y-3.5">
              <div>
                <label
                  htmlFor="intro-login-email"
                  className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                >
                  Email professionnel
                </label>
                <input
                  id="intro-login-email"
                  type="email"
                  autoComplete="email"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  placeholder="ops@votre-boutique.fr"
                  autoFocus
                  required
                  className="h-11 w-full rounded-[11px] border border-[#bde2d8]/16 bg-[#04090a]/60 px-3.5 text-xs text-[#e8f1eb] placeholder:text-[#7c9087] focus:border-[#83f0bd]/55 focus:outline-none focus:ring-2 focus:ring-[#5ee09f]/15"
                />
              </div>

              {loginMode === "password" ? (
                <div>
                  <label
                    htmlFor="intro-login-password"
                    className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
                  >
                    Mot de passe
                  </label>
                  <div className="relative">
                    <input
                      id="intro-login-password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="••••••••"
                      required
                      className="h-11 w-full rounded-[11px] border border-[#bde2d8]/16 bg-[#04090a]/60 pl-3.5 pr-16 text-xs text-[#e8f1eb] placeholder:text-[#7c9087] focus:border-[#83f0bd]/55 focus:outline-none focus:ring-2 focus:ring-[#5ee09f]/15"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 px-1.5 py-1 text-xs font-semibold text-[#9bb0a7] hover:text-[#d7eee1]"
                    >
                      {showPassword ? "Masquer" : "Afficher"}
                    </button>
                  </div>
                </div>
              ) : null}

              {loginInfo ? (
                <div className="rounded-xl border border-[#83f0bd]/30 bg-[#2fa67e]/15 px-3 py-2.5 text-xs text-[#d7ffec]">
                  {loginInfo}
                </div>
              ) : null}

              {loginError ? (
                <div
                  role="alert"
                  className="rounded-xl border border-[#fb8294]/30 bg-[#c2405c]/15 px-3 py-2.5 text-xs text-[#f8b2be]"
                >
                  {loginError}
                </div>
              ) : null}

              <button
                type="submit"
                disabled={loginLoading}
                className="ss-glass ss-btn-primary inline-flex h-11 w-full items-center justify-center gap-2 rounded-[13px] px-4 text-xs font-bold disabled:opacity-60"
              >
                {loginMode === "magic" ? (
                  <Mail className="h-3.5 w-3.5" />
                ) : (
                  <Lock className="h-3.5 w-3.5" />
                )}
                <span>
                  {loginLoading
                    ? "Vérification…"
                    : loginMode === "magic"
                      ? "Recevoir un lien de connexion"
                      : "Accéder à mon espace client"}
                </span>
              </button>

              <div className="text-center">
                <button
                  type="button"
                  onClick={() => {
                    setLoginMode((m) => (m === "password" ? "magic" : "password"));
                    setLoginError(null);
                    setLoginInfo(null);
                  }}
                  className="text-xs font-medium text-[#83f0bd] hover:text-white"
                >
                  {loginMode === "password"
                    ? "Mot de passe oublié ? Recevoir un lien magique"
                    : "Revenir à la connexion par mot de passe"}
                </button>
              </div>
            </form>

            <div className="mt-4 border-t border-[#bde2d8]/10 pt-4 text-center text-xs text-[#9bb0a7]">
              Pas encore de compte ?{" "}
              <Link
                href="/dashboard"
                onClick={() => setLoginOpen(false)}
                className="font-bold text-[#83f0bd] hover:text-white"
              >
                Créer un compte gratuitement →
              </Link>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

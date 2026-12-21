"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Bell,
  Building2,
  ChevronDown,
  ChevronRight,
  Globe,
  KeyRound,
  LayoutGrid,
  LogOut,
  Menu,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { authLogout } from "@/lib/api";
import {
  clearAuthSession,
  useApiKey,
  useAuthSession,
} from "@/lib/auth-store";
import { useRecentAudits } from "@/lib/recent-audits";
import { NewAuditModal, ToastRegion } from "./liquid-modals";
import { useWorkspace } from "./workspace-context";

export function AppShell({
  children,
}: {
  children: React.ReactNode;
}): React.ReactElement {
  const pathname = usePathname();
  const router = useRouter();
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isAuthenticated = session.authenticated || Boolean(apiKey);
  const recentAudits = useRecentAudits();
  const {
    activeAudit,
    searchQuery,
    setSearchQuery,
    searchOpen,
    setSearchOpen,
    openNewAuditModal,
    pushToast,
    sweepTick,
    apiOnline,
  } = useWorkspace();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const isAuditPage = Boolean(pathname?.startsWith("/audit/"));
  const isDashboardPage = Boolean(pathname?.startsWith("/dashboard"));
  const isCspPage = Boolean(pathname?.startsWith("/csp"));
  const isAgencyPage = Boolean(pathname?.startsWith("/agency"));
  const isSecurityPage = Boolean(pathname?.startsWith("/security"));
  const isHomePage = pathname === "/";

  if (isHomePage) {
    return (
      <>
        {children}
        <NewAuditModal />
        <ToastRegion />
      </>
    );
  }

  function handleSiteChange(token: string): void {
    if (!token) {
      openNewAuditModal();
      return;
    }
    const found = recentAudits.find((a) => a.token === token);
    if (found) {
      pushToast(`Rapport sélectionné : ${found.domain}`);
    }
    router.push(`/audit/${encodeURIComponent(token)}`);
  }

  const breadcrumbTarget = isAuditPage
    ? activeAudit?.domain ?? "Rapport d'audit"
    : isCspPage
      ? "CSP Headless (Bêta)"
      : isDashboardPage
        ? "Dashboard"
        : isAgencyPage
          ? "Flotte Agence"
          : isSecurityPage
            ? "Sécurité & RGPD"
            : "Audit instantané";

  const workspaceLabel =
    session.tenant?.name ??
    activeAudit?.domain ??
    recentAudits[0]?.domain ??
    "ScriptSentinel";
  const workspaceInitials = workspaceLabel.slice(0, 2).toUpperCase();

  return (
    <div className="flex min-h-screen w-full">
      {sweepTick > 0 ? (
        <div
          key={sweepTick}
          aria-hidden="true"
          className="ss-sweep-wave active"
        />
      ) : null}

      {mobileNavOpen ? (
        <div
          onClick={() => setMobileNavOpen(false)}
          className="fixed inset-0 z-30 bg-[#030408]/60 backdrop-blur-xs lg:hidden"
        />
      ) : null}

      {/* Clean ScriptSentinel Sidebar */}
      <aside
        aria-label="Navigation principale"
        className={`ss-sidebar fixed inset-y-0 left-0 z-40 flex w-[252px] shrink-0 flex-col px-4 pb-4 pt-6 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between px-2 pb-6">
          <Link
            href="/"
            onClick={() => setMobileNavOpen(false)}
            className="flex items-center gap-2.5 whitespace-nowrap"
          >
            <span className="ss-brand-mark grid h-[34px] w-[34px] shrink-0 place-items-center rounded-[12px]">
              <ShieldCheck className="h-[19px] w-[19px]" />
            </span>
            <span className="font-display text-[17px] font-extrabold tracking-[-0.04em] text-[#83f0bd]">
              ScriptSentinel
            </span>
          </Link>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Fermer le menu"
            className="grid h-8 w-8 place-items-center rounded-lg text-[#9bb0a7] hover:text-white lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mx-2.5 mb-2 mt-1 text-[11px] font-bold uppercase tracking-[1px] text-[#9bb0a7]">
          Surveillance Shopify
        </div>

        <nav className="grid gap-1">
          <Link
            href="/dashboard"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-xs font-semibold transition-all ${
              isDashboardPage
                ? "ss-nav-active"
                : "border-transparent text-[#b2c3bc] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <LayoutGrid className="h-4 w-4 shrink-0" />
            <span className="flex-1">Dashboard</span>
          </Link>

          <Link
            href="/agency"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-xs font-semibold transition-all ${
              isAgencyPage
                ? "ss-nav-active"
                : "border-transparent text-[#b2c3bc] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Building2 className="h-4 w-4 shrink-0" />
            <span className="flex-1">Flotte Agence</span>
          </Link>

          <Link
            href="/dashboard#alertes"
            onClick={() => setMobileNavOpen(false)}
            className="flex min-h-[40px] items-center gap-3 rounded-[13px] border border-transparent px-3 text-left text-xs font-semibold text-[#b2c3bc] transition-all hover:bg-white/[0.045] hover:text-[#eef5f1]"
          >
            <Bell className="h-4 w-4 shrink-0" />
            <span className="flex-1">Alertes</span>
          </Link>

          <Link
            href="/dashboard#parametres-cles-api"
            onClick={() => setMobileNavOpen(false)}
            className="flex min-h-[40px] items-center gap-3 rounded-[13px] border border-transparent px-3 text-left text-xs font-semibold text-[#b2c3bc] transition-all hover:bg-white/[0.045] hover:text-[#eef5f1]"
          >
            <KeyRound className="h-4 w-4 shrink-0" />
            <span className="flex-1">Paramètres &amp; Clés API</span>
          </Link>

          <button
            type="button"
            onClick={() => {
              setMobileNavOpen(false);
              openNewAuditModal();
            }}
            className="mt-1 flex min-h-[40px] items-center gap-3 rounded-[13px] border border-[#83f0bd]/20 bg-[#2fa67e]/10 px-3 text-left text-xs font-semibold text-[#d7ffec] transition-all hover:border-[#83f0bd]/40 hover:bg-[#2fa67e]/20"
          >
            <Sparkles className="h-4 w-4 shrink-0 text-[#83f0bd]" />
            <span className="flex-1">Nouvel audit</span>
          </button>
        </nav>

        <div className="mx-2.5 mb-2 mt-6 text-[11px] font-bold uppercase tracking-[1px] text-[#9bb0a7]">
          Options avancées
        </div>

        <nav className="grid gap-1">
          <Link
            href="/csp"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-2.5 rounded-[13px] border px-3 text-left text-xs font-semibold transition-all ${
              isCspPage
                ? "ss-nav-active"
                : "border-transparent text-[#b2c3bc] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Shield className="h-4 w-4 shrink-0" />
            <span className="flex-1">CSP Headless</span>
            <span className="rounded-md border border-[#83f0bd]/25 bg-[#2fa67e]/15 px-1.5 py-0.5 text-[10px] font-bold text-[#83f0bd]">
              Bêta
            </span>
          </Link>

          <Link
            href="/security"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-2.5 rounded-[13px] border px-3 text-left text-xs font-semibold transition-all ${
              isSecurityPage
                ? "ss-nav-active"
                : "border-transparent text-[#b2c3bc] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span className="flex-1">Sécurité &amp; RGPD</span>
          </Link>
        </nav>

        <div className="flex-1" />

        {/* Workspace Card */}
        <Link
          href="/dashboard"
          onClick={() => setMobileNavOpen(false)}
          className="block rounded-[16px] border border-[var(--line)] bg-white/[0.025] p-3 transition-colors hover:border-[var(--line-hi)]"
        >
          <div className="flex items-center gap-2.5">
            <div className="grid h-7 w-7 place-items-center rounded-[9px] bg-gradient-to-br from-[#49d69b]/35 to-[#194638]/35 text-[11px] font-bold text-[#d5ffea]">
              {workspaceInitials}
            </div>
            <div className="min-w-0 flex-1 truncate text-xs font-bold text-[#eef5f1]">
              {workspaceLabel}
            </div>
            <ChevronDown className="h-3.5 w-3.5 text-[#9bb0a7]" />
          </div>
          <div className="mt-2 text-xs text-[#9bb0a7]">
            {isAuthenticated ? (
              <>
                Espace <span className="text-[#83f0bd]">Connecté</span>
                {session.user?.email ? ` · ${session.user.email}` : ""}
              </>
            ) : (
              <>
                Mode <span className="text-[#83f0bd]">Découverte</span> · 1
                essai offert
              </>
            )}
          </div>
        </Link>

        {/* System Status Footer */}
        <div className="mt-3 flex items-center gap-2 px-2 py-1.5 text-xs text-[#9bb0a7]">
          <span
            className={`h-[7px] w-[7px] rounded-full ${
              apiOnline === false
                ? "bg-[#fb8294] shadow-[0_0_10px_#fb8294]"
                : "bg-[#4ed9ac] shadow-[0_0_10px_#4ed9ac]"
            }`}
          />
          <span>
            {apiOnline === false
              ? "Service momentanément indisponible"
              : "Service opérationnel"}
          </span>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="ss-topbar sticky top-0 z-20 flex min-h-[66px] items-center justify-between gap-3 px-4 sm:px-7 lg:px-10">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Ouvrir la navigation"
              className="grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#9bb0a7] hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-xs text-[#9bb0a7]">
              <Link
                href="/"
                className="hidden transition-colors hover:text-[#eef5f1] sm:inline"
              >
                ScriptSentinel
              </Link>
              <ChevronRight className="hidden h-3.5 w-3.5 text-[#7c9087] sm:inline" />
              <strong className="truncate font-semibold text-[#dce8e1]">
                {breadcrumbTarget}
              </strong>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {recentAudits.length > 0 ? (
              <label className="flex min-h-[34px] items-center gap-1.5 rounded-[11px] border border-[#83f0bd]/15 bg-[#17593d]/18 px-2.5 text-[#83f0bd]">
                <span className="sr-only">Choisir un rapport récent</span>
                <Globe className="h-3.5 w-3.5 shrink-0" />
                <select
                  value={activeAudit?.token ?? ""}
                  onChange={(e) => handleSiteChange(e.target.value)}
                  className="max-w-[140px] cursor-pointer appearance-none bg-transparent text-xs font-semibold text-[#e5fff1] focus:outline-none"
                >
                  <option value="" className="bg-[#0e1717] text-[#eef5f1]">
                    Nouvel audit…
                  </option>
                  {recentAudits.map((item) => (
                    <option
                      key={item.token}
                      value={item.token}
                      className="bg-[#0e1717] text-[#eef5f1]"
                    >
                      {item.domain}
                    </option>
                  ))}
                </select>
                <ChevronDown className="h-3.5 w-3.5 text-[#9bb0a7]" />
              </label>
            ) : null}

            <button
              type="button"
              onClick={() => setSearchOpen(!searchOpen)}
              aria-label="Rechercher dans le rapport"
              className="grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#9bb0a7] transition-colors hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white"
            >
              <Search className="h-4 w-4" />
            </button>

            <span className="hidden h-5 w-px bg-[var(--line)] sm:block" />

            {isAuthenticated ? (
              <button
                type="button"
                onClick={() => {
                  void authLogout().catch(() => {});
                  clearAuthSession();
                  pushToast("Session déconnectée.");
                }}
                title="Se déconnecter"
                className="flex items-center gap-2 rounded-[11px] border border-[var(--line)] bg-white/[0.03] px-2.5 py-1.5 text-xs font-semibold text-[#dce8e1] transition-colors hover:border-[var(--line-hi)] hover:text-white"
              >
                <LogOut className="h-3.5 w-3.5 text-[#83f0bd]" />
                <span className="hidden sm:inline">Déconnexion</span>
              </button>
            ) : (
              <Link
                href="/dashboard"
                className="flex items-center gap-2 rounded-[11px] px-2 py-1 text-xs font-semibold text-[#dce8e1] transition-colors hover:text-white"
              >
                <span className="grid h-7 w-7 place-items-center rounded-full border border-[#83f0bd]/25 bg-[radial-gradient(circle_at_30%_20%,#42c98d,#173f35_78%)] text-[10px] font-bold text-[#e5fff1]">
                  SS
                </span>
                <span>Espace Client</span>
              </Link>
            )}
          </div>
        </header>

        {searchOpen ? (
          <div className="ss-no-print fixed right-4 top-[74px] z-40 w-[min(320px,calc(100vw-32px))] sm:right-10">
            <div className="flex items-center gap-2 rounded-[13px] border border-[#bde2d8]/25 bg-[#0e1717]/95 px-3 shadow-[0_16px_40px_rgba(0,0,0,0.45)] backdrop-blur-xl">
              <Search className="h-3.5 w-3.5 text-[#83f0bd]" />
              <input
                type="text"
                aria-label="Filtrer les scripts ou domaines"
                placeholder="Filtrer un script ou domaine…"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    setSearchQuery("");
                    setSearchOpen(false);
                  }
                }}
                autoFocus
                className="h-10 flex-1 bg-transparent text-xs text-[#eef5f1] placeholder:text-[#9bb0a7] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  setSearchQuery("");
                  setSearchOpen(false);
                }}
                aria-label="Fermer la recherche"
                className="text-[#9bb0a7] hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ) : null}

        <main className="mx-auto w-full max-w-[1470px] flex-1 px-4 pb-14 pt-7 sm:px-7 lg:px-10">
          {children}
        </main>
      </div>

      <NewAuditModal />
      <ToastRegion />
    </div>
  );
}

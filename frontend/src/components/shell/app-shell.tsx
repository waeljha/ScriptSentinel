"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Bell,
  Building2,
  ChevronDown,
  ChevronRight,
  Code2,
  Globe,
  LayoutGrid,
  LogOut,
  Menu,
  Monitor,
  Route,
  Search,
  Settings,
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
import {
  NewAuditModal,
  OpticalSettingsDrawer,
  ToastRegion,
} from "./liquid-modals";
import { type AuditViewTab, useWorkspace } from "./workspace-context";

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
    activeTab,
    setActiveTab,
    activeAudit,
    searchQuery,
    setSearchQuery,
    searchOpen,
    setSearchOpen,
    openNewAuditModal,
    settingsOpen,
    setSettingsOpen,
    pushToast,
    sweepTick,
    apiOnline,
  } = useWorkspace();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const isAuditPage = Boolean(pathname?.startsWith("/audit/"));
  const isDashboardPage = Boolean(pathname?.startsWith("/dashboard"));
  const isCspPage = Boolean(pathname?.startsWith("/csp"));
  const isAgencyPage = Boolean(pathname?.startsWith("/agency"));
  const isHomePage = pathname === "/";

  // Landing page uses the dedicated Sentinel intro header/layout (no sidebar)
  if (isHomePage) {
    return (
      <>
        {children}
        <OpticalSettingsDrawer />
        <NewAuditModal />
        <ToastRegion />
      </>
    );
  }

  function handleAuditTabNav(tab: AuditViewTab): void {
    setMobileNavOpen(false);
    if (isAuditPage) {
      setActiveTab(tab);
      return;
    }
    if (recentAudits.length > 0) {
      setActiveTab(tab);
      router.push(`/audit/${encodeURIComponent(recentAudits[0].token)}`);
      return;
    }
    openNewAuditModal();
    pushToast("Lancez un audit Shopify pour ouvrir cette section.");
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
      ? "Monitoring CSP"
      : isDashboardPage
        ? "Dashboard Client"
        : isAgencyPage
          ? "Flotte Agence"
          : "Audit instantané";

  const workspaceLabel =
    activeAudit?.domain ?? recentAudits[0]?.domain ?? "Sentinel";
  const workspaceInitials = workspaceLabel.slice(0, 2).toUpperCase();

  return (
    <div className="flex min-h-screen w-full">
      {/* Liquid sweep transition wave */}
      {sweepTick > 0 ? (
        <div
          key={sweepTick}
          aria-hidden="true"
          className="ss-sweep-wave active"
        />
      ) : null}

      {/* Mobile backdrop */}
      {mobileNavOpen ? (
        <div
          onClick={() => setMobileNavOpen(false)}
          className="fixed inset-0 z-30 bg-[#030408]/60 backdrop-blur-xs lg:hidden"
        />
      ) : null}

      {/* Sticky Sentinel Emerald Liquid Glass Sidebar */}
      <aside
        aria-label="Navigation principale"
        className={`ss-sidebar fixed inset-y-0 left-0 z-40 flex w-[252px] shrink-0 flex-col px-4 pb-4 pt-6 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileNavOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between px-2 pb-7">
          <Link
            href="/"
            onClick={() => setMobileNavOpen(false)}
            className="flex items-center gap-2.5 whitespace-nowrap"
          >
            <span className="ss-brand-mark grid h-[34px] w-[34px] shrink-0 place-items-center rounded-[12px]">
              <ShieldCheck className="h-[19px] w-[19px]" />
            </span>
            <span className="font-display text-[17px] font-extrabold tracking-[-0.04em] text-[#83f0bd]">
              Sentinel
            </span>
          </Link>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Fermer le menu"
            className="grid h-8 w-8 place-items-center rounded-lg text-[#91a29c] hover:text-white lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mx-2.5 mb-2 mt-1 text-[10px] font-bold uppercase tracking-[1.12px] text-[#667771]">
          Espace de travail
        </div>

        <nav className="grid gap-1">
          <button
            type="button"
            onClick={() => {
              setMobileNavOpen(false);
              if (isAuditPage) {
                setActiveTab("overview");
              } else {
                router.push("/");
              }
            }}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAuditPage && activeTab === "overview"
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <LayoutGrid className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Vue d&apos;ensemble</span>
          </button>

          <button
            type="button"
            onClick={() => handleAuditTabNav("scripts")}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAuditPage && activeTab === "scripts"
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Code2 className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Scripts &amp; apps</span>
            {activeAudit && activeAudit.alertCount > 0 ? (
              <span className="rounded-[9px] border border-[#f97d97]/25 bg-[#c2405c]/15 px-1.5 py-0.5 text-[10px] font-bold text-[#f394a6]">
                {activeAudit.alertCount}
              </span>
            ) : null}
          </button>

          <button
            type="button"
            onClick={() => handleAuditTabNav("readiness")}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAuditPage && activeTab === "readiness"
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Globe className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">AI readiness</span>
          </button>

          <button
            type="button"
            onClick={() => handleAuditTabNav("journey")}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAuditPage && activeTab === "journey"
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Route className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Parcours &amp; replay</span>
          </button>

          <Link
            href="/agency"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAgencyPage
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Building2 className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Flotte agence</span>
          </Link>

          <Link
            href="/dashboard"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isDashboardPage
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Bell className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Dashboard &amp; alertes</span>
          </Link>

          <Link
            href="/csp"
            onClick={() => setMobileNavOpen(false)}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isCspPage
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Shield className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Monitoring CSP</span>
          </Link>
        </nav>

        <div className="mx-2.5 mb-2 mt-6 text-[10px] font-bold uppercase tracking-[1.12px] text-[#667771]">
          Gestion
        </div>

        <nav className="grid gap-1">
          <button
            type="button"
            onClick={() => handleAuditTabNav("actions")}
            className={`flex min-h-[40px] items-center gap-3 rounded-[13px] border px-3 text-left text-[12.5px] font-semibold transition-all ${
              isAuditPage && activeTab === "actions"
                ? "ss-nav-active"
                : "border-transparent text-[#91a29c] hover:bg-white/[0.045] hover:text-[#eef5f1]"
            }`}
          >
            <Settings className="h-[16px] w-[16px] shrink-0" />
            <span className="flex-1">Plan de remédiation</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setMobileNavOpen(false);
              openNewAuditModal();
            }}
            className="flex min-h-[40px] items-center gap-3 rounded-[13px] border border-transparent px-3 text-left text-[12.5px] font-semibold text-[#91a29c] transition-all hover:bg-white/[0.045] hover:text-[#eef5f1]"
          >
            <Sparkles className="h-[16px] w-[16px] shrink-0 text-[#83f0bd]" />
            <span className="flex-1">Nouvel audit</span>
          </button>
        </nav>

        <div className="flex-1" />

        {/* Worker Card */}
        <div className="ss-worker-card mb-3 p-3">
          <div className="flex items-center gap-2">
            <span className="grid h-7 w-7 place-items-center rounded-[9px] border border-[#83f0bd]/20 bg-[#2fa67e]/15 text-[#83f0bd]">
              <Monitor className="h-3.5 w-3.5" />
            </span>
            <span className="flex-1 text-[11px] font-bold text-[#e5fff1]">
              Worker Playwright
            </span>
            <span
              className={`h-2 w-2 rounded-full ${
                apiOnline === false
                  ? "bg-[#fb8294] shadow-[0_0_10px_#fb8294]"
                  : "bg-[#4ed9ac] shadow-[0_0_10px_#4ed9ac]"
              }`}
            />
          </div>
          <div className="my-2 font-mono text-[9px] uppercase tracking-wide text-[#83a698]">
            {apiOnline === false
              ? "API :8000 · HORS LIGNE"
              : "SENTINEL · CHROMIUM ACTIF"}
          </div>
          <div className="flex gap-1.5">
            <button
              type="button"
              onClick={() =>
                openNewAuditModal(
                  activeAudit ? `https://${activeAudit.domain}` : ""
                )
              }
              className="min-h-[28px] flex-1 rounded-[8px] border border-[#83f0bd]/15 bg-[#071c16]/50 px-2 text-[10px] font-semibold text-[#b8f5d4] transition-colors hover:border-[#83f0bd]/40 hover:bg-[#2fa67e]/20 hover:text-white"
            >
              Scan rapide
            </button>
            <button
              type="button"
              onClick={() => setSettingsOpen(!settingsOpen)}
              className="min-h-[28px] flex-1 rounded-[8px] border border-[#83f0bd]/15 bg-[#071c16]/50 px-2 text-[10px] font-semibold text-[#b8f5d4] transition-colors hover:border-[#83f0bd]/40 hover:bg-[#2fa67e]/20 hover:text-white"
            >
              Optique
            </button>
          </div>
        </div>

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
            <div className="min-w-0 flex-1 truncate text-[11px] font-bold text-[#eef5f1]">
              {workspaceLabel}
            </div>
            <ChevronDown className="h-3.5 w-3.5 text-[#799087]" />
          </div>
          <div className="mt-2 text-[10px] text-[#91a29c]">
            {isAuthenticated ? (
              <>
                Espace <span className="text-[#83f0bd]">Connecté</span>
                {session.user?.email ? ` · ${session.user.email}` : ""}
              </>
            ) : (
              <>
                Mode <span className="text-[#83f0bd]">Démo</span> · 1 essai
                offert
              </>
            )}
          </div>
        </Link>

        {/* System Status Footer */}
        <div className="mt-3 flex items-center gap-2 px-2 py-1.5 text-[10px] text-[#7c9087]">
          <span
            className={`h-[7px] w-[7px] rounded-full ${
              apiOnline === false
                ? "bg-[#fb8294] shadow-[0_0_10px_#fb8294]"
                : "bg-[#4ed9ac] shadow-[0_0_10px_#4ed9ac]"
            }`}
          />
          <span>
            {apiOnline === false
              ? "API backend non joignable"
              : "Tous les systèmes sont opérationnels"}
          </span>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Sticky Topbar */}
        <header className="ss-topbar sticky top-0 z-20 flex min-h-[66px] items-center justify-between gap-3 px-4 sm:px-7 lg:px-10">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Ouvrir la navigation"
              className="grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#91a29c] hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-[11px] text-[#667771]">
              <Link
                href="/"
                className="hidden transition-colors hover:text-[#eef5f1] sm:inline"
              >
                Sentinel
              </Link>
              <ChevronRight className="hidden h-3.5 w-3.5 text-[#495c55] sm:inline" />
              <span className="hidden sm:inline">Audits</span>
              <ChevronRight className="hidden h-3.5 w-3.5 text-[#495c55] sm:inline" />
              <strong className="truncate font-semibold text-[#dce8e1]">
                {breadcrumbTarget}
              </strong>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Real Recent Audits Site Picker */}
            {recentAudits.length > 0 ? (
              <label className="flex min-h-[34px] items-center gap-1.5 rounded-[11px] border border-[#83f0bd]/15 bg-[#17593d]/18 px-2.5 text-[#83f0bd]">
                <span className="sr-only">Choisir un rapport récent</span>
                <Globe className="h-3.5 w-3.5 shrink-0" />
                <select
                  value={activeAudit?.token ?? ""}
                  onChange={(e) => handleSiteChange(e.target.value)}
                  className="max-w-[140px] cursor-pointer appearance-none bg-transparent text-[11px] font-semibold text-[#e5fff1] focus:outline-none"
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
                <ChevronDown className="h-3.5 w-3.5 text-[#749286]" />
              </label>
            ) : null}

            <button
              type="button"
              onClick={() => setSearchOpen(!searchOpen)}
              aria-label="Rechercher dans le rapport"
              className="grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#91a29c] transition-colors hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white"
            >
              <Search className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => {
                if (activeAudit && activeAudit.alertCount > 0) {
                  pushToast(
                    `${activeAudit.alertCount} alerte(s) à examiner sur ${activeAudit.domain}.`
                  );
                } else {
                  router.push("/dashboard");
                }
              }}
              aria-label="Notifications"
              className="relative grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#91a29c] transition-colors hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white"
            >
              <Bell className="h-4 w-4" />
              {activeAudit && activeAudit.alertCount > 0 ? (
                <span className="absolute right-2 top-2 h-1.5 w-1.5 rounded-full bg-[#fb8294]" />
              ) : null}
            </button>

            <button
              type="button"
              onClick={() => setSettingsOpen(!settingsOpen)}
              aria-label="Réglages d'apparence"
              title="Réglages d'apparence"
              className="grid h-9 w-9 place-items-center rounded-[12px] border border-transparent text-[#91a29c] transition-colors hover:border-[var(--line-hi)] hover:bg-white/[0.05] hover:text-white"
            >
              <Settings className="h-4 w-4" />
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
                className="flex items-center gap-2 rounded-[11px] border border-[var(--line)] bg-white/[0.03] px-2.5 py-1.5 text-[11px] font-semibold text-[#dce8e1] transition-colors hover:border-[var(--line-hi)] hover:text-white"
              >
                <LogOut className="h-3.5 w-3.5 text-[#83f0bd]" />
                <span className="hidden sm:inline">Déconnexion</span>
              </button>
            ) : (
              <Link
                href="/dashboard"
                className="flex items-center gap-2 rounded-[11px] px-2 py-1 text-[11px] font-semibold text-[#dce8e1] transition-colors hover:text-white"
              >
                <span className="grid h-7 w-7 place-items-center rounded-full border border-[#83f0bd]/25 bg-[radial-gradient(circle_at_30%_20%,#42c98d,#173f35_78%)] text-[10px] font-bold text-[#e5fff1]">
                  SS
                </span>
                <span className="hidden sm:inline">Espace Client</span>
              </Link>
            )}
          </div>
        </header>

        {/* Quick Search Bar Overlay */}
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
                className="h-10 flex-1 bg-transparent text-xs text-[#eef5f1] placeholder:text-[#667771] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  setSearchQuery("");
                  setSearchOpen(false);
                }}
                aria-label="Fermer la recherche"
                className="text-[#91a29c] hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ) : null}

        {/* Page Content */}
        <main className="mx-auto w-full max-w-[1470px] flex-1 px-4 pb-14 pt-7 sm:px-7 lg:px-10">
          {children}
        </main>
      </div>

      <OpticalSettingsDrawer />
      <NewAuditModal />
      <ToastRegion />
    </div>
  );
}

"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  Shield,
} from "lucide-react";
import { CspAlertsPanel } from "@/components/csp/csp-alerts-panel";
import { CspCollectorPanel } from "@/components/csp/csp-collector-panel";
import { CspCoverageCard } from "@/components/csp/csp-coverage-card";
import { CspGitHubPanel } from "@/components/csp/csp-github-panel";
import {
  CspCredentialsExplainer,
  CspOnboardingChecklist,
} from "@/components/csp/csp-onboarding-checklist";
import { CspPatchPanel } from "@/components/csp/csp-patch-panel";
import { CspViolationsTable } from "@/components/csp/csp-violations-table";
import { TenantAuthPanel } from "@/components/tenant-auth-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  createAlertDestination,
  deleteAlertDestination,
  fetchLiveCspPolicy,
  getCspCoverage,
  getCspOverview,
  getCspPatchSuggestion,
  getGitHubIntegration,
  listAlertDestinations,
  listCspViolations,
  listStores,
  rotateCspToken,
  runCspPrCheck,
  sendTestCspViolation,
  testAlertDestination,
  updateAlertDestination,
  updateCspSettings,
  updateCspViolationTriage,
  upsertGitHubIntegration,
} from "@/lib/api";
import {
  clearAuthSession,
  useApiKey,
  useAuthSession,
} from "@/lib/auth-store";
import type {
  AlertChannelType,
  AlertDestinationItem,
  CspCoverageDetail,
  CspOverview,
  CspPatchSuggestion,
  CspPrCheckResult,
  CspTriageStatus,
  CspViolationListResponse,
  GitHubIntegrationConfig,
  StoreItem,
} from "@/lib/types";

type CspTab =
  | "violations"
  | "patch"
  | "collector"
  | "alerts"
  | "github"
  | "coverage";

export default function CspMonitoringPage(): React.ReactElement {
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isAuthenticated = session.authenticated || Boolean(apiKey);
  const [stores, setStores] = useState<StoreItem[]>([]);
  const [selectedStoreId, setSelectedStoreId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<CspTab>("violations");

  const [overview, setOverview] = useState<CspOverview | null>(null);
  const [violations, setViolations] = useState<CspViolationListResponse>({
    items: [],
    total: 0,
    directives: [],
  });
  const [coverage, setCoverage] = useState<CspCoverageDetail | null>(null);
  const [patchSuggestion, setPatchSuggestion] =
    useState<CspPatchSuggestion | null>(null);
  const [destinations, setDestinations] = useState<AlertDestinationItem[]>([]);
  const [githubConfig, setGithubConfig] =
    useState<GitHubIntegrationConfig | null>(null);
  const [prPrefill, setPrPrefill] = useState<{
    base: string;
    head: string;
  } | null>(null);

  const [statusFilter, setStatusFilter] = useState<CspTriageStatus | "all">(
    "all"
  );
  const [directiveFilter, setDirectiveFilter] = useState("");
  const [dispositionFilter, setDispositionFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const [loading, setLoading] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [fetchingLive, setFetchingLive] = useState(false);
  const [sendingTestViolation, setSendingTestViolation] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerInfo, setBannerInfo] = useState<string | null>(null);

  const loadStores = useCallback(async (key: string | null) => {
    setLoading(true);
    setBannerError(null);
    try {
      const storeList = await listStores(key);
      setStores(storeList.items);
      const queryStore =
        typeof window !== "undefined"
          ? new URLSearchParams(window.location.search).get("store")
          : null;
      setSelectedStoreId((prev) => {
        if (queryStore && storeList.items.some((s) => s.id === queryStore)) {
          return queryStore;
        }
        if (prev && storeList.items.some((s) => s.id === prev)) return prev;
        return storeList.items[0]?.id ?? null;
      });
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Impossible de charger vos projets.";
      setBannerError(msg);
      if (
        msg.toLowerCase().includes("api key") ||
        msg.toLowerCase().includes("authentification requise")
      ) {
        clearAuthSession();
      }
    } finally {
      setLoading(false);
    }
  }, []);

  const loadViolations = useCallback(
    async (key: string | null, storeId: string) => {
      const data = await listCspViolations(key, storeId, {
        status: statusFilter === "all" ? undefined : statusFilter,
        directive: directiveFilter || undefined,
        disposition: dispositionFilter || undefined,
        search: searchQuery.trim() || undefined,
      });
      setViolations(data);
    },
    [statusFilter, directiveFilter, dispositionFilter, searchQuery]
  );

  const loadStoreCspData = useCallback(
    async (key: string | null, storeId: string) => {
      setLoading(true);
      setBannerError(null);
      try {
        const [ov, cov, patch, dests, gh] = await Promise.all([
          getCspOverview(key, storeId),
          getCspCoverage(key, storeId),
          getCspPatchSuggestion(key, storeId),
          listAlertDestinations(key, storeId),
          getGitHubIntegration(key, storeId),
        ]);
        setOverview(ov);
        setCoverage(cov);
        setPatchSuggestion(patch);
        setDestinations(dests);
        setGithubConfig(gh);
        await loadViolations(key, storeId);
      } catch (err) {
        setBannerError(
          err instanceof Error
            ? err.message
            : "Impossible de charger les données CSP."
        );
      } finally {
        setLoading(false);
      }
    },
    [loadViolations]
  );

  useEffect(() => {
    if (isAuthenticated) void loadStores(apiKey);
  }, [isAuthenticated, apiKey, loadStores]);

  useEffect(() => {
    if (isAuthenticated && selectedStoreId) {
      void loadStoreCspData(apiKey, selectedStoreId);
    } else {
      setOverview(null);
      setCoverage(null);
      setPatchSuggestion(null);
      setDestinations([]);
      setGithubConfig(null);
      setViolations({ items: [], total: 0, directives: [] });
    }
  }, [isAuthenticated, apiKey, selectedStoreId, loadStoreCspData]);

  useEffect(() => {
    if (isAuthenticated && selectedStoreId) {
      void loadViolations(apiKey, selectedStoreId).catch(() => {
        // Error surfaced on full refresh
      });
    }
  }, [isAuthenticated, apiKey, selectedStoreId, loadViolations]);

  if (!isAuthenticated) {
    return <TenantAuthPanel />;
  }

  async function handleRotateToken(): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setRotating(true);
    setBannerError(null);
    setBannerInfo(null);
    try {
      const updated = await rotateCspToken(apiKey, selectedStoreId);
      setOverview(updated);
      setBannerInfo(
        "Nouveau token de collecte généré. Pensez à mettre à jour vos en-têtes CSP."
      );
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Échec de rotation du token."
      );
    } finally {
      setRotating(false);
    }
  }

  async function handleUpdateTriage(
    groupId: string,
    payload: { status?: CspTriageStatus; triage_notes?: string }
  ): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setBannerError(null);
    try {
      await updateCspViolationTriage(apiKey, selectedStoreId, groupId, payload);
      await loadStoreCspData(apiKey, selectedStoreId);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Échec de mise à jour du triage."
      );
    }
  }

  async function handleSavePolicy(payload: {
    csp_alert_threshold: number;
    csp_alert_cooldown_minutes: number;
  }): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setBannerError(null);
    setBannerInfo(null);
    try {
      const updated = await updateCspSettings(apiKey, selectedStoreId, payload);
      setOverview(updated);
      setBannerInfo("Seuils anti-bruit CSP mis à jour.");
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Échec de mise à jour des seuils."
      );
    }
  }

  async function handleCreateDestination(payload: {
    channel: AlertChannelType;
    name: string;
    target_url: string;
    signing_secret?: string;
    min_occurrences: number;
    cooldown_minutes: number;
  }): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setBannerError(null);
    setBannerInfo(null);
    try {
      await createAlertDestination(apiKey, selectedStoreId, payload);
      setDestinations(await listAlertDestinations(apiKey, selectedStoreId));
      setBannerInfo(`Destination « ${payload.name} » ajoutée et chiffrée.`);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Impossible d'ajouter cette destination d'alerte."
      );
    }
  }

  async function handleToggleDestination(
    dest: AlertDestinationItem
  ): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    try {
      await updateAlertDestination(apiKey, selectedStoreId, dest.id, {
        is_enabled: !dest.is_enabled,
      });
      setDestinations(await listAlertDestinations(apiKey, selectedStoreId));
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Mise à jour impossible."
      );
    }
  }

  async function handleDeleteDestination(
    dest: AlertDestinationItem
  ): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    try {
      await deleteAlertDestination(apiKey, selectedStoreId, dest.id);
      setDestinations(await listAlertDestinations(apiKey, selectedStoreId));
      setBannerInfo(`Destination « ${dest.name} » supprimée.`);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Suppression impossible."
      );
    }
  }

  async function handleTestDestination(
    dest: AlertDestinationItem
  ): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setBannerError(null);
    setBannerInfo(null);
    try {
      const res = await testAlertDestination(apiKey, selectedStoreId, dest.id);
      setDestinations(await listAlertDestinations(apiKey, selectedStoreId));
      if (res.status === "sent") {
        setBannerInfo(
          `Test envoyé à « ${dest.name} » (HTTP ${res.http_status ?? 200}) — ${res.reason}.`
        );
      } else {
        setBannerError(
          `Échec du test sur « ${dest.name} » : ${res.error ?? res.status}`
        );
      }
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Échec d'envoi du test."
      );
    }
  }

  async function handleSaveGitHub(payload: {
    repository: string;
    default_branch: string;
    monitored_paths: string[];
    webhook_secret?: string;
    is_enabled: boolean;
  }): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setBannerError(null);
    setBannerInfo(null);
    try {
      const updated = await upsertGitHubIntegration(
        apiKey,
        selectedStoreId,
        payload
      );
      setGithubConfig(updated);
      setBannerInfo(`Dépôt GitHub « ${updated.repository} » configuré.`);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Impossible d'enregistrer l'intégration GitHub."
      );
    }
  }

  async function handleFetchLivePolicy(): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setFetchingLive(true);
    setBannerError(null);
    setBannerInfo(null);
    try {
      const updated = await fetchLiveCspPolicy(apiKey, selectedStoreId);
      setPatchSuggestion(updated);
      setBannerInfo(
        updated.observed_mode === "none"
          ? `Sonde exécutée sur ${updated.domain} : aucun en-tête CSP détecté actuellement.`
          : `En-tête CSP (${updated.observed_mode}) capturé en production sur ${updated.domain}.`
      );
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Impossible de capturer les en-têtes CSP en production."
      );
    } finally {
      setFetchingLive(false);
    }
  }

  async function handleRunPrCheck(payload: {
    base_policy?: string;
    head_policy?: string;
    diff_text?: string;
  }): Promise<CspPrCheckResult> {
    if (!isAuthenticated || !selectedStoreId) {
      throw new Error("Aucun projet sélectionné.");
    }
    const res = await runCspPrCheck(apiKey, selectedStoreId, payload);
    setGithubConfig(await getGitHubIntegration(apiKey, selectedStoreId));
    return res;
  }

  async function handleSendTestViolation(): Promise<void> {
    if (!isAuthenticated || !selectedStoreId) return;
    setSendingTestViolation(true);
    setBannerError(null);
    setBannerInfo(null);
    try {
      const res = await sendTestCspViolation(apiKey, selectedStoreId);
      setBannerInfo(
        `Violation CSP de test reçue (${res.accepted} rapport accepté, ${res.new_groups} groupe créé).`
      );
      await loadStoreCspData(apiKey, selectedStoreId);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Impossible d'envoyer la violation CSP de test."
      );
    } finally {
      setSendingTestViolation(false);
    }
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-[0.8px] text-[#9bb0a7]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#57d6a8] shadow-[0_0_9px_rgba(87,214,168,0.8)]" />
            Options avancées <span className="text-[#7c9087]">/</span> CSP
            Headless &amp; Cloudflare (Bêta)
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2.5">
            <h1 className="font-display text-3xl font-bold tracking-[-0.04em] text-[#f3f4fa]">
              CSP Headless / Cloudflare
            </h1>
            <Badge tone="info">Bêta</Badge>
          </div>
          <p className="mt-1 text-xs text-[#9bb0a7]">
            Collectez vos violations CSP réelles (report-uri &amp; report-to),
            regroupez-les par empreinte et générez un patch minimal pour vos PR.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {stores.length > 0 ? (
            <select
              aria-label="Choisir un projet"
              value={selectedStoreId ?? ""}
              onChange={(e) => setSelectedStoreId(e.target.value)}
              className="rounded-[11px] border border-[var(--line)] bg-[#0b1514] px-3 py-2 text-xs font-semibold text-[#eef5f1] focus:border-[#83f0bd]/40 focus:outline-none"
            >
              {stores.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.domain})
                </option>
              ))}
            </select>
          ) : null}
          <Button
            variant="outline"
            size="sm"
            disabled={loading || !selectedStoreId}
            onClick={() =>
              selectedStoreId && void loadStoreCspData(apiKey, selectedStoreId)
            }
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Actualiser
          </Button>
        </div>
      </div>

      {bannerError ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-[14px] border border-[#fb8294]/30 bg-[#c2405c]/15 p-3.5 text-xs text-[#f8b2be]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
          <span>{bannerError}</span>
        </div>
      ) : null}

      {bannerInfo ? (
        <div className="flex items-start gap-2.5 rounded-[14px] border border-[#56d6a8]/30 bg-[#2fa67e]/15 p-3.5 text-xs text-[#b5f2db]">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#6de0b5]" />
          <span>{bannerInfo}</span>
        </div>
      ) : null}

      <div className="rounded-[14px] border border-[#ebbd74]/25 bg-[#a97a2a]/10 px-4 py-3 text-xs text-[#f6deb0]">
        <strong className="font-semibold text-[#ffe8bd]">
          Pour boutiques Shopify Headless / Hydrogen ou proxifiées Cloudflare :
        </strong>{" "}
        ce module bêta nécessite la maîtrise de vos en-têtes HTTP (Cloudflare,
        Hydrogen, Vercel ou Netlify). Pour une boutique Shopify Liquid standard,
        la surveillance synthétique checkout dans le Dashboard suffit sans
        aucune configuration CSP.
      </div>

      <CspCredentialsExplainer />

      {stores.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-12 text-center">
            <Shield className="h-8 w-8 text-[#83f0bd]" />
            <div className="text-sm font-semibold text-[#eef5f1]">
              Aucun projet enregistré
            </div>
            <p className="max-w-md text-xs text-[#8992aa]">
              Ajoutez d&apos;abord une application ou boutique dans le Dashboard
              Client pour obtenir son URL de collecte CSP dédiée.
            </p>
            <Link
              href="/dashboard"
              className="rounded-[11px] bg-[#2fa67e]/25 px-4 py-2 text-xs font-semibold text-[#d5ffea] ring-1 ring-[#83f0bd]/30 hover:bg-[#2fa67e]/35"
            >
              Ouvrir le Dashboard Client
            </Link>
          </CardContent>
        </Card>
      ) : overview ? (
        <>
          {overview.total_reports_received === 0 ? (
            <CspOnboardingChecklist
              overview={overview}
              sendingTest={sendingTestViolation}
              onSendTestViolation={handleSendTestViolation}
              onOpenCollectorTab={() => setActiveTab("collector")}
              onOpenPatchTab={() => setActiveTab("patch")}
            />
          ) : null}

          {/* KPI Strip */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="ss-panel p-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
                Groupes à trier
              </div>
              <div className="mt-2 flex items-center justify-between">
                <span className="font-display text-2xl font-bold text-[#f1f3fa]">
                  {overview.open_groups}
                </span>
                <Badge tone={overview.open_groups > 0 ? "warning" : "success"}>
                  {overview.open_groups > 0 ? "À examiner" : "À jour"}
                </Badge>
              </div>
            </div>

            <div className="ss-panel p-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
                Rapports collectés
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-display text-2xl font-bold text-[#f1f3fa]">
                  {overview.total_reports_received.toLocaleString("fr-FR")}
                </span>
                <span className="text-[11px] text-[#7e899f]">
                  {overview.total_groups} groupe(s)
                </span>
              </div>
            </div>

            <div className="ss-panel p-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
                Actifs (24 h)
              </div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="font-display text-2xl font-bold text-[#f1f3fa]">
                  {overview.active_last_24h}
                </span>
                <span className="text-[11px] text-[#7e899f]">
                  {overview.coverage.observed_pages_count} page(s) vue(s)
                </span>
              </div>
            </div>

            <div className="ss-panel p-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
                Canaux d&apos;alerte
              </div>
              <div className="mt-2 flex items-center justify-between">
                <span className="font-display text-2xl font-bold text-[#f1f3fa]">
                  {destinations.filter((d) => d.is_enabled).length}
                </span>
                <span className="text-[11px] text-[#7e899f]">
                  Silence {overview.csp_alert_cooldown_minutes} min
                </span>
              </div>
            </div>
          </div>

          {/* Navigation Tabs */}
          <div
            role="tablist"
            aria-label="Sections CSP Headless"
            className="ss-glass inline-flex flex-wrap gap-1 rounded-[13px] p-1"
          >
            {(
              [
                ["violations", `Violations & Triage (${overview.total_groups})`],
                [
                  "patch",
                  `Patch CSP & Prod${
                    patchSuggestion?.proposed_additions.length
                      ? ` (${patchSuggestion.proposed_additions.length})`
                      : ""
                  }`,
                ],
                ["collector", "Collecteur & Déploiement"],
                ["alerts", `Alertes Équipe (${destinations.length})`],
                ["github", "GitHub PR Check"],
                ["coverage", "Couverture observée"],
              ] as const
            ).map(([tabKey, label], index, tabsList) => {
              const isSelected = activeTab === tabKey;
              return (
                <button
                  key={tabKey}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  tabIndex={isSelected ? 0 : -1}
                  onClick={() => setActiveTab(tabKey)}
                  onKeyDown={(e) => {
                    let nextIdx: number | null = null;
                    if (e.key === "ArrowRight") {
                      nextIdx = (index + 1) % tabsList.length;
                    } else if (e.key === "ArrowLeft") {
                      nextIdx = (index - 1 + tabsList.length) % tabsList.length;
                    } else if (e.key === "Home") {
                      nextIdx = 0;
                    } else if (e.key === "End") {
                      nextIdx = tabsList.length - 1;
                    }
                    if (nextIdx !== null) {
                      e.preventDefault();
                      setActiveTab(tabsList[nextIdx][0]);
                      const container = e.currentTarget.parentElement;
                      const buttons = container?.querySelectorAll<HTMLButtonElement>(
                        '[role="tab"]'
                      );
                      buttons?.[nextIdx]?.focus();
                    }
                  }}
                  className={`rounded-[9px] px-3 py-1.5 text-xs font-semibold transition-all ${
                    isSelected
                      ? "bg-[#45d6a0]/20 text-[#d5ffea] ring-1 ring-[#83f0bd]/25"
                      : "text-[#9bb0a7] hover:text-white"
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          {activeTab === "violations" ? (
            <CspViolationsTable
              groups={violations.items}
              total={violations.total}
              directives={violations.directives}
              groupingRule={overview.grouping_rule}
              statusFilter={statusFilter}
              directiveFilter={directiveFilter}
              dispositionFilter={dispositionFilter}
              searchQuery={searchQuery}
              onStatusFilterChange={setStatusFilter}
              onDirectiveFilterChange={setDirectiveFilter}
              onDispositionFilterChange={setDispositionFilter}
              onSearchQueryChange={setSearchQuery}
              onUpdateTriage={handleUpdateTriage}
            />
          ) : null}

          {activeTab === "patch" && patchSuggestion ? (
            <CspPatchPanel
              patch={patchSuggestion}
              fetchingLive={fetchingLive}
              onFetchLiveHeaders={handleFetchLivePolicy}
              onOpenInPrCheck={(base, head) => {
                setPrPrefill({ base, head });
                setActiveTab("github");
              }}
            />
          ) : null}

          {activeTab === "collector" ? (
            <CspCollectorPanel
              overview={overview}
              rotating={rotating}
              onRotateToken={handleRotateToken}
            />
          ) : null}

          {activeTab === "alerts" ? (
            <CspAlertsPanel
              overview={overview}
              destinations={destinations}
              onSaveProjectPolicy={handleSavePolicy}
              onCreateDestination={handleCreateDestination}
              onToggleDestination={handleToggleDestination}
              onDeleteDestination={handleDeleteDestination}
              onTestDestination={handleTestDestination}
            />
          ) : null}

          {activeTab === "github" ? (
            <CspGitHubPanel
              overview={overview}
              integration={githubConfig}
              prefillBasePolicy={prPrefill?.base}
              prefillHeadPolicy={prPrefill?.head}
              onSaveIntegration={handleSaveGitHub}
              onRunPrCheck={handleRunPrCheck}
            />
          ) : null}

          {activeTab === "coverage" && coverage ? (
            <CspCoverageCard coverage={coverage} />
          ) : null}
        </>
      ) : null}
    </div>
  );
}

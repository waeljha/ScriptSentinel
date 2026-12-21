"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  CreditCard,
  ExternalLink,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Video,
} from "lucide-react";
import { AlertsStatusCard } from "@/components/dashboard/alerts-status-card";
import { ApiKeysSettingsCard } from "@/components/dashboard/api-keys-settings-card";
import { EvidenceVideoModal } from "@/components/dashboard/evidence-video-modal";
import { TenantAuthPanel } from "@/components/tenant-auth-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  createCheckoutSession,
  createPortalSession,
  createStore,
  deleteStore,
  getMyTenant,
  getSubscriptionStatus,
  listStoreIncidents,
  listStoreRuns,
  listStores,
  triggerStoreAudit,
  updateIncidentStatus,
  updateStore,
} from "@/lib/api";
import {
  clearAuthSession,
  useApiKey,
  useAuthSession,
} from "@/lib/auth-store";
import type {
  BillingSubscriptionStatus,
  IncidentItem,
  PlanTier,
  RunSummary,
  StoreItem,
  TenantProfile,
} from "@/lib/types";
import {
  formatDateTime,
  formatIntervalLabel,
  normalizeStoreUrlInput,
  severityLabel,
  statusLabel,
} from "@/lib/utils";

type RunFilter = "all" | "healthy" | "bot_challenge" | "incident_detected";

export default function ClientDashboardPage(): React.ReactElement {
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isAuthenticated = session.authenticated || Boolean(apiKey);
  const [selectedPlan, setSelectedPlan] = useState<PlanTier>("starter");

  const [tenant, setTenant] = useState<TenantProfile | null>(null);
  const [subscription, setSubscription] =
    useState<BillingSubscriptionStatus | null>(null);
  const [stores, setStores] = useState<StoreItem[]>([]);
  const [selectedStoreId, setSelectedStoreId] = useState<string | null>(null);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [runFilter, setRunFilter] = useState<RunFilter>("all");
  const [evidenceRun, setEvidenceRun] = useState<RunSummary | null>(null);

  const [loading, setLoading] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerInfo, setBannerInfo] = useState<string | null>(null);

  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [newAlertEmail, setNewAlertEmail] = useState("");
  const [newSlackUrl, setNewSlackUrl] = useState("");
  const [addingStore, setAddingStore] = useState(false);

  const loadWorkspace = useCallback(async (key: string | null) => {
    setLoading(true);
    setBannerError(null);
    try {
      const [me, storeList, sub] = await Promise.all([
        getMyTenant(key),
        listStores(key),
        getSubscriptionStatus(key),
      ]);
      setTenant(me);
      setStores(storeList.items);
      setSubscription(sub);
      setSelectedStoreId((prev) => {
        if (prev && storeList.items.some((s) => s.id === prev)) return prev;
        return storeList.items[0]?.id ?? null;
      });
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Impossible de charger l'espace.";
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

  const loadStoreDetails = useCallback(
    async (key: string | null, storeId: string) => {
      try {
        const [storeRuns, storeIncidents] = await Promise.all([
          listStoreRuns(key, storeId, 20),
          listStoreIncidents(key, storeId),
        ]);
        setRuns(storeRuns);
        setIncidents(storeIncidents);
      } catch (err) {
        setBannerError(
          err instanceof Error
            ? err.message
            : "Erreur lors du chargement des détails de la boutique."
        );
      }
    },
    []
  );

  useEffect(() => {
    if (isAuthenticated) void loadWorkspace(apiKey);
  }, [isAuthenticated, apiKey, loadWorkspace]);

  useEffect(() => {
    const plan = new URLSearchParams(window.location.search).get("plan");
    if (plan === "starter" || plan === "professional" || plan === "agency") {
      setSelectedPlan(plan);
    }
  }, []);

  useEffect(() => {
    if (isAuthenticated && selectedStoreId) {
      void loadStoreDetails(apiKey, selectedStoreId);
    } else {
      setRuns([]);
      setIncidents([]);
    }
  }, [isAuthenticated, apiKey, selectedStoreId, loadStoreDetails]);

  const filteredRuns = useMemo(() => {
    if (runFilter === "all") return runs;
    return runs.filter((r) => r.status === runFilter);
  }, [runs, runFilter]);

  if (!isAuthenticated) {
    return <TenantAuthPanel defaultPlan={selectedPlan} />;
  }

  const selectedStore =
    stores.find((s) => s.id === selectedStoreId) ?? stores[0] ?? null;
  const totalOpenIncidents = stores.reduce(
    (acc, s) => acc + s.open_incidents_count,
    0
  );

  async function handleCreateStore(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!isAuthenticated) return;
    setBannerError(null);
    setBannerInfo(null);
    setAddingStore(true);
    try {
      const created = await createStore(apiKey, {
        name: newName.trim(),
        url: normalizeStoreUrlInput(newUrl),
        alert_email: newAlertEmail.trim() || undefined,
        slack_webhook_url: newSlackUrl.trim() || undefined,
      });
      setNewName("");
      setNewUrl("");
      setNewAlertEmail("");
      setNewSlackUrl("");
      setBannerInfo(`Boutique « ${created.name} » enregistrée avec succès.`);
      await loadWorkspace(apiKey);
      setSelectedStoreId(created.id);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Échec d'ajout de la boutique."
      );
    } finally {
      setAddingStore(false);
    }
  }

  async function handleTriggerAudit(store: StoreItem): Promise<void> {
    if (!isAuthenticated) return;
    setBannerError(null);
    setBannerInfo(`Lancement de l'audit avec consensus pour ${store.domain}…`);
    try {
      const res = await triggerStoreAudit(apiKey, store.id, false);
      setBannerInfo(
        `Audit démarré pour ${store.domain} (run ${res.run_id.slice(0, 8)}).`
      );
      await loadStoreDetails(apiKey, store.id);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Impossible de lancer l'audit."
      );
    }
  }

  async function handleToggleActive(store: StoreItem): Promise<void> {
    if (!isAuthenticated) return;
    try {
      await updateStore(apiKey, store.id, { is_active: !store.is_active });
      await loadWorkspace(apiKey);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Mise à jour impossible."
      );
    }
  }

  async function handleDeleteStore(store: StoreItem): Promise<void> {
    if (!isAuthenticated) return;
    try {
      await deleteStore(apiKey, store.id);
      setBannerInfo(`Boutique ${store.domain} supprimée.`);
      await loadWorkspace(apiKey);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Suppression impossible."
      );
    }
  }

  async function handleResolveIncident(
    storeId: string,
    incidentId: string,
    nextStatus: "acknowledged" | "resolved"
  ): Promise<void> {
    if (!isAuthenticated) return;
    try {
      await updateIncidentStatus(apiKey, storeId, incidentId, nextStatus);
      await Promise.all([
        loadStoreDetails(apiKey, storeId),
        loadWorkspace(apiKey),
      ]);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Impossible de mettre à jour l'incident."
      );
    }
  }

  async function handleUpgrade(plan: PlanTier): Promise<void> {
    if (!isAuthenticated) return;
    setBannerError(null);
    try {
      const checkoutSession = await createCheckoutSession(apiKey, plan);
      window.location.assign(checkoutSession.checkout_url);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Configuration Stripe indisponible dans cet environnement."
      );
    }
  }

  async function handleBillingPortal(): Promise<void> {
    if (!isAuthenticated) return;
    setBannerError(null);
    try {
      const portal = await createPortalSession(apiKey);
      window.location.assign(portal.portal_url);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Aucun abonnement Stripe actif rattaché à ce compte."
      );
    }
  }

  const subStatusTone =
    subscription?.subscription_status === "active"
      ? "success"
      : subscription?.in_grace_period
        ? "warning"
        : subscription?.grace_period_expired ||
            subscription?.subscription_status === "canceled"
          ? "danger"
          : "info";

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.9px] text-[#8b95ad]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#57d6a8] shadow-[0_0_9px_rgba(87,214,168,0.8)]" />
            Espace client <span className="text-[#58637a]">/</span> Surveillance
            continue
          </div>
          <h1 className="mt-2 font-display text-3xl font-bold tracking-[-0.04em] text-[#f3f4fa]">
            Dashboard Client {tenant ? `— ${tenant.name}` : ""}
          </h1>
          <p className="mt-1 text-xs text-[#8790a7]">
            Surveillance continue 24/7, preuves vidéo .webm privées et alertes
            d&apos;incidents confirmés.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void loadWorkspace(apiKey)}
            disabled={loading}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Actualiser
          </Button>
          {subscription?.stripe_customer_id ? (
            <Button variant="outline" size="sm" onClick={handleBillingPortal}>
              <CreditCard className="h-3.5 w-3.5" />
              Portail Stripe
            </Button>
          ) : null}
        </div>
      </div>

      {/* Grace Period Banners */}
      {subscription?.in_grace_period && subscription.grace_period_ends_at ? (
        <div
          role="alert"
          className="ss-panel flex flex-col justify-between gap-3 border-[#f3c575]/35 bg-[#a97a2a]/12 p-4 text-xs text-[#f3c575] sm:flex-row sm:items-center"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-semibold">
                Échec de paiement — période de grâce de 7 jours active
              </div>
              <p className="mt-0.5 text-[11px] opacity-85">
                Surveillance et accès aux preuves actifs jusqu&apos;au{" "}
                <strong>
                  {formatDateTime(subscription.grace_period_ends_at)}
                </strong>
                .
              </p>
            </div>
          </div>
          {subscription.stripe_customer_id ? (
            <Button variant="outline" size="sm" onClick={handleBillingPortal}>
              Mettre à jour la carte
            </Button>
          ) : null}
        </div>
      ) : null}

      {subscription?.grace_period_expired ? (
        <div
          role="alert"
          className="ss-alert-panel flex flex-col justify-between gap-3 border-[#fb8294]/40 p-4 text-xs text-[#ffd5dc] sm:flex-row sm:items-center"
        >
          <div className="flex items-start gap-2.5">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
            <div>
              <div className="font-semibold">
                Période de grâce expirée — nouveaux audits suspendus
              </div>
              <p className="mt-0.5 text-[11px] text-[#f8b2be]">
                Historique et preuves .webm consultables en lecture seule.
              </p>
            </div>
          </div>
          {subscription.stripe_customer_id ? (
            <Button variant="danger" size="sm" onClick={handleBillingPortal}>
              Régulariser sur Stripe
            </Button>
          ) : null}
        </div>
      ) : null}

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

      {/* KPI Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Offre &amp; Abonnement
          </div>
          <div className="mt-2.5 flex items-center justify-between gap-2">
            <span className="font-display text-2xl font-bold capitalize text-[#f1f3fa]">
              {tenant?.plan ?? "—"}
            </span>
            <Badge tone={subStatusTone}>
              {subscription?.subscription_status ??
                tenant?.subscription_status ??
                "inactive"}
            </Badge>
          </div>
        </div>

        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Quota Boutiques
          </div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="font-display text-2xl font-bold text-[#f1f3fa]">
              {stores.length} / {tenant?.max_stores ?? 1}
            </span>
            <span className="text-[11px] text-[#7e899f]">
              {tenant
                ? formatIntervalLabel(tenant.check_interval_minutes)
                : "—"}
            </span>
          </div>
        </div>

        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Runs ce mois-ci
          </div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="font-display text-2xl font-bold text-[#f1f3fa]">
              {subscription?.monthly_runs_used ?? 0}
              {subscription?.monthly_runs_limit
                ? ` / ${subscription.monthly_runs_limit.toLocaleString("fr-FR")}`
                : ""}
            </span>
            <span className="text-[11px] text-[#7e899f]">
              Vidéo {subscription?.video_retention_days ?? 7} j
            </span>
          </div>
        </div>

        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Incidents Ouverts
          </div>
          <div className="mt-2.5 flex items-center justify-between">
            <span className="font-display text-2xl font-bold text-[#f1f3fa]">
              {totalOpenIncidents}
            </span>
            <Badge tone={totalOpenIncidents > 0 ? "danger" : "success"}>
              {totalOpenIncidents > 0 ? "Action requise" : "Tout est sain"}
            </Badge>
          </div>
        </div>
      </div>

      {/* Stripe Self-Serve Bar */}
      <div className="ss-alert-panel p-5">
        <div className="flex flex-col items-start justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="font-display text-base font-bold text-[#f3f4fa]">
              Abonnements self-serve Stripe Billing
            </div>
            <div className="mt-1 text-[11px] text-[#a5acc0]">
              Starter 39 €/mois HT (1 boutique • 6 h) • Professional 89 €/mois
              HT (5 boutiques • 1 h) • Agency 229 €/mois HT (10 boutiques • 1 h
              / 15 min prioritaire)
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleUpgrade("starter")}
            >
              Starter (39 € HT)
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => void handleUpgrade("professional")}
            >
              Professional (89 € HT)
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleUpgrade("agency")}
            >
              Agency (229 € HT)
            </Button>
          </div>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Plus className="h-4 w-4 text-[#83f0bd]" />
                Ajouter une boutique Shopify
              </CardTitle>
              <CardDescription>
                Validation Anti-SSRF stricte (HTTPS public uniquement).
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleCreateStore} className="space-y-2.5">
                <Input
                  aria-label="Nom de la boutique Shopify"
                  placeholder="Nom (ex: Boutique France)"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  required
                />
                <Input
                  aria-label="URL HTTPS de la boutique Shopify"
                  placeholder="https://ma-boutique.com"
                  value={newUrl}
                  onChange={(e) => setNewUrl(e.target.value)}
                  required
                />
                <Input
                  aria-label="Email d'alerte dédié (optionnel)"
                  type="email"
                  placeholder="Email d'alerte dédié (optionnel)"
                  value={newAlertEmail}
                  onChange={(e) => setNewAlertEmail(e.target.value)}
                />
                <Input
                  aria-label="Webhook Slack HTTPS (optionnel)"
                  placeholder="Webhook Slack HTTPS (optionnel)"
                  value={newSlackUrl}
                  onChange={(e) => setNewSlackUrl(e.target.value)}
                />
                <Button type="submit" disabled={addingStore} className="w-full">
                  {addingStore
                    ? "Validation & ajout…"
                    : "Activer la surveillance"}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">
                Boutiques surveillées ({stores.length})
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {stores.length === 0 ? (
                <p className="text-xs text-[#7e899f]">
                  Aucune boutique enregistrée pour le moment.
                </p>
              ) : (
                stores.map((store) => {
                  const st = statusLabel(store.last_status);
                  const active = selectedStore?.id === store.id;
                  return (
                    <button
                      key={store.id}
                      type="button"
                      onClick={() => setSelectedStoreId(store.id)}
                      className={`w-full rounded-[14px] border p-3 text-left transition-all ${
                        active
                          ? "border-[#83f0bd]/35 bg-[#45d6a0]/12"
                          : "border-[var(--line)] bg-white/[0.02] hover:border-[var(--line-hi)]"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-semibold text-[#edf0f9]">
                          {store.name}
                        </span>
                        <Badge tone={st.tone}>{st.label}</Badge>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[11px] text-[#7e899f]">
                        <span className="truncate">{store.domain}</span>
                        <span>
                          {!store.is_active
                            ? "En pause"
                            : store.open_incidents_count > 0
                              ? `${store.open_incidents_count} incident(s)`
                              : formatIntervalLabel(
                                  store.check_interval_minutes
                                )}
                        </span>
                      </div>
                    </button>
                  );
                })
              )}
            </CardContent>
          </Card>

          <div id="alertes">
            <AlertsStatusCard
              apiKey={apiKey}
              tenant={tenant}
              selectedStore={selectedStore}
              incidents={incidents}
            />
          </div>
        </div>

        {/* Selected Store Runs & Incidents */}
        <div className="space-y-4 lg:col-span-2">
          {!selectedStore ? (
            <Card>
              <CardContent className="py-14 text-center text-xs text-[#8992aa]">
                Ajoutez votre première boutique Shopify pour démarrer la
                surveillance synthétique et consulter vos runs &amp; preuves
                .webm.
              </CardContent>
            </Card>
          ) : (
            <>
              <Card>
                <CardHeader>
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div>
                      <CardTitle className="font-display text-xl font-bold text-[#f3f4fa]">
                        {selectedStore.name}
                      </CardTitle>
                      <CardDescription>
                        {selectedStore.url} •{" "}
                        {formatIntervalLabel(
                          selectedStore.check_interval_minutes
                        )}{" "}
                        • Dernier contrôle :{" "}
                        {formatDateTime(selectedStore.last_checked_at)}
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Link
                        href={`/csp?store=${encodeURIComponent(selectedStore.id)}`}
                        className="inline-flex items-center gap-1.5 rounded-[11px] border border-[#83f0bd]/25 bg-[#2fa67e]/15 px-3 py-1.5 text-xs font-semibold text-[#b5f2db] transition-colors hover:bg-[#2fa67e]/25 hover:text-white"
                      >
                        <Shield className="h-3.5 w-3.5" />
                        Monitoring CSP
                      </Link>
                      <Button
                        variant="primary"
                        size="sm"
                        onClick={() => void handleTriggerAudit(selectedStore)}
                      >
                        <Play className="h-3.5 w-3.5" />
                        Lancer un audit
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => void handleToggleActive(selectedStore)}
                      >
                        <Pause className="h-3.5 w-3.5" />
                        {selectedStore.is_active ? "Pause" : "Réactiver"}
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => void handleDeleteStore(selectedStore)}
                        aria-label={`Supprimer ${selectedStore.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>
              </Card>

              <Card>
                <CardHeader>
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <CardTitle className="text-sm">
                      Exécutions &amp; preuves WebM ({filteredRuns.length})
                    </CardTitle>
                    <div className="ss-glass inline-flex flex-wrap gap-1 rounded-[11px] p-1">
                      {(
                        [
                          ["all", "Tous"],
                          ["healthy", "Normal"],
                          ["bot_challenge", "Protection anti-bot"],
                          ["incident_detected", "Incident"],
                        ] as const
                      ).map(([filterKey, label]) => (
                        <button
                          key={filterKey}
                          type="button"
                          onClick={() => setRunFilter(filterKey)}
                          className={`rounded-[8px] px-2.5 py-1 text-xs font-semibold transition-all ${
                            runFilter === filterKey
                              ? "bg-[#9379ff]/20 text-[#e5e1ff]"
                              : "text-[#9bb0a7] hover:text-white"
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  {filteredRuns.length === 0 ? (
                    <p className="text-xs text-[#7e899f]">
                      {runs.length === 0
                        ? "Aucun run exécuté. Cliquez sur « Lancer un audit » pour établir votre baseline SSIM & SHA-256."
                        : "Aucun run ne correspond à ce filtre de statut."}
                    </p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-[#a3afd3]/10 text-xs font-bold uppercase tracking-wider text-[#9bb0a7]">
                            <th className="py-2.5 pr-3">Date</th>
                            <th className="px-3 py-2.5">Statut</th>
                            <th className="px-3 py-2.5">Tags 2027</th>
                            <th className="px-3 py-2.5">SSIM Mobile</th>
                            <th className="py-2.5 pl-3 text-right">
                              Preuves .webm
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#a3afd3]/8">
                          {filteredRuns.map((run) => {
                            const rst = statusLabel(run.status);
                            const hasVideo =
                              Boolean(run.has_video_mobile) ||
                              Boolean(run.has_video_desktop) ||
                              run.status === "incident_detected";
                            return (
                              <tr key={run.id}>
                                <td className="py-3 pr-3 text-[#c9d0df]">
                                  {formatDateTime(run.started_at)}
                                </td>
                                <td className="px-3 py-3">
                                  <Badge tone={rst.tone}>{rst.label}</Badge>
                                </td>
                                <td className="px-3 py-3 font-semibold text-[#e1e4ee]">
                                  {run.deprecated_script_tags_count}
                                </td>
                                <td className="px-3 py-3 text-[#a5acc0]">
                                  {run.mobile_ssim_score !== null
                                    ? `${(run.mobile_ssim_score * 100).toFixed(1)}%`
                                    : "Baseline"}
                                </td>
                                <td className="py-3 pl-3 text-right">
                                  <div className="flex items-center justify-end gap-2">
                                    {hasVideo ? (
                                      <Button
                                        size="sm"
                                        variant="outline"
                                        onClick={() => setEvidenceRun(run)}
                                      >
                                        <Video className="h-3.5 w-3.5 text-[#83f0bd]" />
                                        Preuve .webm
                                      </Button>
                                    ) : (
                                      <span className="text-xs text-[#9bb0a7]">
                                        Purge saine
                                      </span>
                                    )}
                                    <Link
                                      href={`/audit/${encodeURIComponent(run.public_token)}`}
                                      className="inline-flex items-center gap-1 text-xs font-semibold text-[#83dff0] hover:text-white"
                                    >
                                      Rapport{" "}
                                      <ExternalLink className="h-3 w-3" />
                                    </Link>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">
                    Incidents confirmés ({incidents.length})
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-2.5">
                  {incidents.length === 0 ? (
                    <p className="text-xs text-[#7e899f]">
                      Aucun incident confirmé enregistré sur cette boutique.
                    </p>
                  ) : (
                    incidents.map((inc) => {
                      const sev = severityLabel(inc.severity);
                      return (
                        <div
                          key={inc.id}
                          className="flex flex-col justify-between gap-3 rounded-[14px] border border-[var(--line)] bg-white/[0.025] p-3.5 sm:flex-row sm:items-center"
                        >
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge tone={sev.tone}>{sev.label}</Badge>
                              <Badge
                                tone={
                                  inc.status === "resolved"
                                    ? "success"
                                    : inc.status === "acknowledged"
                                      ? "info"
                                      : "danger"
                                }
                              >
                                {inc.status}
                              </Badge>
                              <span className="text-[11px] text-[#7e899f]">
                                {formatDateTime(inc.created_at)}
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-[#edf0f9]">
                              {inc.title}
                            </div>
                            <p className="text-[11px] text-[#8791a9]">
                              {inc.description}
                            </p>
                          </div>

                          {inc.status !== "resolved" ? (
                            <div className="flex shrink-0 gap-2">
                              {inc.status === "open" ? (
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() =>
                                    void handleResolveIncident(
                                      selectedStore.id,
                                      inc.id,
                                      "acknowledged"
                                    )
                                  }
                                >
                                  Reconnaître
                                </Button>
                              ) : null}
                              <Button
                                variant="primary"
                                size="sm"
                                onClick={() =>
                                  void handleResolveIncident(
                                    selectedStore.id,
                                    inc.id,
                                    "resolved"
                                  )
                                }
                              >
                                Résoudre
                              </Button>
                            </div>
                          ) : null}
                        </div>
                      );
                    })
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </div>
      </div>

      {/* Paramètres -> Clés API & Token CI */}
      <ApiKeysSettingsCard apiKey={apiKey} />

      {evidenceRun && selectedStore ? (
        <EvidenceVideoModal
          apiKey={apiKey}
          storeId={selectedStore.id}
          storeName={selectedStore.name}
          run={evidenceRun}
          onClose={() => setEvidenceRun(null)}
        />
      ) : null}
    </div>
  );
}

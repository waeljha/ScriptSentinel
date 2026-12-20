"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  CheckCircle2,
  CreditCard,
  ExternalLink,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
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
import { setStoredApiKey, useApiKey } from "@/lib/auth-store";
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

export default function ClientDashboardPage(): React.ReactElement {
  const apiKey = useApiKey();
  const [selectedPlan, setSelectedPlan] = useState<PlanTier>("starter");

  const [tenant, setTenant] = useState<TenantProfile | null>(null);
  const [subscription, setSubscription] =
    useState<BillingSubscriptionStatus | null>(null);
  const [stores, setStores] = useState<StoreItem[]>([]);
  const [selectedStoreId, setSelectedStoreId] = useState<string | null>(null);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);

  const [loading, setLoading] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerInfo, setBannerInfo] = useState<string | null>(null);

  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [newAlertEmail, setNewAlertEmail] = useState("");
  const [newSlackUrl, setNewSlackUrl] = useState("");
  const [addingStore, setAddingStore] = useState(false);

  const loadWorkspace = useCallback(async (key: string) => {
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
      if (msg.toLowerCase().includes("api key")) {
        setStoredApiKey(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  const loadStoreDetails = useCallback(async (key: string, storeId: string) => {
    try {
      const [storeRuns, storeIncidents] = await Promise.all([
        listStoreRuns(key, storeId, 15),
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
  }, []);

  useEffect(() => {
    if (apiKey) {
      void loadWorkspace(apiKey);
    }
  }, [apiKey, loadWorkspace]);

  useEffect(() => {
    const plan = new URLSearchParams(window.location.search).get("plan");
    if (plan === "starter" || plan === "professional" || plan === "agency") {
      setSelectedPlan(plan);
    }
  }, []);

  useEffect(() => {
    if (apiKey && selectedStoreId) {
      void loadStoreDetails(apiKey, selectedStoreId);
    } else {
      setRuns([]);
      setIncidents([]);
    }
  }, [apiKey, selectedStoreId, loadStoreDetails]);

  if (!apiKey) {
    return (
      <div className="px-4">
        <TenantAuthPanel defaultPlan={selectedPlan} />
      </div>
    );
  }

  const selectedStore =
    stores.find((s) => s.id === selectedStoreId) ?? stores[0] ?? null;
  const totalOpenIncidents = stores.reduce(
    (acc, s) => acc + s.open_incidents_count,
    0
  );

  async function handleCreateStore(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!apiKey) return;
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
    if (!apiKey) return;
    setBannerError(null);
    setBannerInfo(`Lancement de l'audit avec consensus pour ${store.domain}…`);
    try {
      const res = await triggerStoreAudit(apiKey, store.id, false);
      setBannerInfo(
        `Audit démarré pour ${store.domain} — rapport disponible sous /audit/${res.public_token}.`
      );
      await loadStoreDetails(apiKey, store.id);
    } catch (err) {
      setBannerError(
        err instanceof Error ? err.message : "Impossible de lancer l'audit."
      );
    }
  }

  async function handleToggleActive(store: StoreItem): Promise<void> {
    if (!apiKey) return;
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
    if (!apiKey) return;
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
    if (!apiKey) return;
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
    if (!apiKey) return;
    setBannerError(null);
    try {
      const session = await createCheckoutSession(apiKey, plan);
      window.location.assign(session.checkout_url);
    } catch (err) {
      setBannerError(
        err instanceof Error
          ? err.message
          : "Configuration Stripe indisponible dans cet environnement."
      );
    }
  }

  async function handleBillingPortal(): Promise<void> {
    if (!apiKey) return;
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

  return (
    <div className="mx-auto max-w-7xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="font-serif text-3xl font-normal tracking-tight text-[#12141c] sm:text-4xl">
            Dashboard Client {tenant ? `— ${tenant.name}` : ""}
          </h1>
          <p className="mt-1 text-sm text-[#5b6275]">
            Surveillance continue 24/7, historique des preuves WebM et gestion
            des incidents.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void loadWorkspace(apiKey)}
            disabled={loading}
          >
            <RefreshCw className="h-4 w-4" />
            Actualiser
          </Button>
          {subscription?.stripe_customer_id ? (
            <Button variant="outline" size="sm" onClick={handleBillingPortal}>
              <CreditCard className="h-4 w-4" />
              Portail Stripe
            </Button>
          ) : null}
        </div>
      </div>

      {bannerError ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{bannerError}</span>
        </div>
      ) : null}

      {bannerInfo ? (
        <div className="flex items-start gap-2 rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-900">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
          <span>{bannerInfo}</span>
        </div>
      ) : null}

      {/* KPI & Stripe Plan Strip */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Offre &amp; Abonnement
            </div>
            <div className="mt-2 flex items-center justify-between">
              <span className="font-serif text-2xl capitalize text-[#12141c]">
                {tenant?.plan ?? "—"}
              </span>
              <Badge
                tone={
                  tenant?.subscription_status === "active" ? "success" : "info"
                }
              >
                {tenant?.subscription_status ?? "inactive"}
              </Badge>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Quota Boutiques
            </div>
            <div className="mt-2 font-serif text-2xl text-[#12141c]">
              {stores.length} / {tenant?.max_stores ?? 1}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Cadence Planifiée
            </div>
            <div className="mt-2 font-serif text-2xl text-[#12141c]">
              {tenant
                ? formatIntervalLabel(tenant.check_interval_minutes)
                : "—"}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Incidents Ouverts
            </div>
            <div className="mt-2 flex items-center justify-between">
              <span className="font-serif text-3xl text-[#12141c]">
                {totalOpenIncidents}
              </span>
              <Badge tone={totalOpenIncidents > 0 ? "danger" : "success"}>
                {totalOpenIncidents > 0 ? "Action requise" : "Tout est sain"}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Stripe Upgrade Bar */}
      <div className="bg-wren-lavender rounded-3xl p-6 shadow-soft">
        <div className="flex flex-col items-start justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="font-serif text-xl text-[#12141c]">
              Passez à une surveillance plus fréquente avec Stripe Billing
            </div>
            <div className="mt-0.5 text-xs text-[#3f475e]">
              Starter 39 €/mois HT (1 boutique • 6 h • 150 runs/mois • vidéo 14 j)
              • Professional 89 €/mois HT (5 boutiques • 1 h • 4 000 runs/mois •
              vidéo 30 j) • Agency 229 €/mois HT (25 boutiques • 15 min •
              75 000 runs/mois • vidéo 90 j)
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
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Plus className="h-4 w-4 text-indigo-500" />
                Ajouter une boutique Shopify
              </CardTitle>
              <CardDescription>
                Validation Anti-SSRF stricte (HTTPS public uniquement).
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleCreateStore} className="space-y-3">
                <Input
                  placeholder="Nom (ex: Boutique France)"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  required
                />
                <Input
                  placeholder="https://ma-boutique.com"
                  value={newUrl}
                  onChange={(e) => setNewUrl(e.target.value)}
                  required
                />
                <Input
                  type="email"
                  placeholder="Email d'alerte dédié (optionnel)"
                  value={newAlertEmail}
                  onChange={(e) => setNewAlertEmail(e.target.value)}
                />
                <Input
                  placeholder="Webhook Slack HTTPS (optionnel)"
                  value={newSlackUrl}
                  onChange={(e) => setNewSlackUrl(e.target.value)}
                />
                <Button
                  type="submit"
                  disabled={addingStore}
                  className="w-full"
                >
                  {addingStore ? "Validation & ajout…" : "Activer la surveillance"}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                Mes boutiques ({stores.length})
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {stores.length === 0 ? (
                <p className="text-sm text-[#5b6275]">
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
                      className={`w-full rounded-2xl border p-3.5 text-left transition-all ${
                        active
                          ? "border-indigo-300 bg-indigo-50/50"
                          : "border-slate-200/80 hover:bg-slate-50/80"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-semibold text-[#12141c]">
                          {store.name}
                        </span>
                        <Badge tone={st.tone}>{st.label}</Badge>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-xs text-[#5b6275]">
                        <span className="truncate">{store.domain}</span>
                        <span>
                          {store.open_incidents_count > 0
                            ? `${store.open_incidents_count} incident(s)`
                            : formatIntervalLabel(store.check_interval_minutes)}
                        </span>
                      </div>
                    </button>
                  );
                })
              )}
            </CardContent>
          </Card>
        </div>

        {/* Selected Store Details */}
        <div className="space-y-6 lg:col-span-2">
          {!selectedStore ? (
            <Card>
              <CardContent className="py-16 text-center text-sm text-[#5b6275]">
                Ajoutez votre première boutique Shopify pour démarrer la
                surveillance synthétique.
              </CardContent>
            </Card>
          ) : (
            <>
              <Card>
                <CardHeader>
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div>
                      <CardTitle className="font-serif text-2xl font-normal">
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
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>
              </Card>

              {/* Incidents Panel */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">
                    Incidents détectés ({incidents.length})
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  {incidents.length === 0 ? (
                    <p className="text-sm text-[#5b6275]">
                      Aucun incident enregistré sur cette boutique.
                    </p>
                  ) : (
                    incidents.map((inc) => {
                      const sev = severityLabel(inc.severity);
                      return (
                        <div
                          key={inc.id}
                          className="flex flex-col justify-between gap-3 rounded-2xl border border-slate-200/80 bg-slate-50/50 p-4 sm:flex-row sm:items-center"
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
                              <span className="text-xs text-slate-400">
                                {formatDateTime(inc.created_at)}
                              </span>
                            </div>
                            <div className="font-semibold text-[#12141c]">
                              {inc.title}
                            </div>
                            <p className="text-xs text-[#5b6275]">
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

              {/* Historical Runs Table */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">
                    Historique des exécutions ({runs.length})
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {runs.length === 0 ? (
                    <p className="text-sm text-[#5b6275]">
                      Aucun run exécuté. Cliquez sur « Lancer un audit » pour
                      établir votre baseline SSIM &amp; SHA-256.
                    </p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-sm">
                        <thead>
                          <tr className="border-b border-slate-200/80 text-xs uppercase text-[#5b6275]">
                            <th className="py-2.5 pr-3">Date</th>
                            <th className="px-3 py-2.5">Statut</th>
                            <th className="px-3 py-2.5">Script Tags 2027</th>
                            <th className="px-3 py-2.5">SSIM Mobile</th>
                            <th className="pl-3 py-2.5 text-right">Rapport</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {runs.map((run) => {
                            const rst = statusLabel(run.status);
                            return (
                              <tr key={run.id}>
                                <td className="py-3 pr-3 text-xs text-[#5b6275]">
                                  {formatDateTime(run.started_at)}
                                </td>
                                <td className="px-3 py-3">
                                  <Badge tone={rst.tone}>{rst.label}</Badge>
                                </td>
                                <td className="px-3 py-3 text-xs font-medium">
                                  {run.deprecated_script_tags_count}
                                </td>
                                <td className="px-3 py-3 text-xs">
                                  {run.mobile_ssim_score !== null
                                    ? `${(run.mobile_ssim_score * 100).toFixed(1)}%`
                                    : "Baseline"}
                                </td>
                                <td className="pl-3 py-3 text-right">
                                  <Link
                                    href={`/audit/${encodeURIComponent(
                                      run.public_token
                                    )}`}
                                    className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:underline"
                                  >
                                    Voir <ExternalLink className="h-3 w-3" />
                                  </Link>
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
            </>
          )}
        </div>
      </div>
    </div>
  );
}

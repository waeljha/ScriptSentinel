"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertCircle,
  Building2,
  CheckCircle2,
  ExternalLink,
  FileDown,
  Play,
  Plus,
  RefreshCw,
  Search,
} from "lucide-react";
import {
  createStore,
  getMyTenant,
  getPublicAuditReport,
  listStoreRuns,
  listStores,
  triggerStoreAudit,
} from "@/lib/api";
import { setStoredApiKey, useApiKey } from "@/lib/auth-store";
import type { RunSummary, StoreItem, TenantProfile } from "@/lib/types";
import {
  formatDateTime,
  formatIntervalLabel,
  normalizeStoreUrlInput,
  statusLabel,
} from "@/lib/utils";
import { generateAuditPdfBlob } from "@/components/pdf/pdf-download-button";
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

type FleetFilter = "all" | "incidents" | "healthy" | "isolated";

export default function AgencyFleetPage(): React.ReactElement {
  const apiKey = useApiKey();

  const [tenant, setTenant] = useState<TenantProfile | null>(null);
  const [stores, setStores] = useState<StoreItem[]>([]);
  const [latestRunByStore, setLatestRunByStore] = useState<
    Record<string, RunSummary | undefined>
  >({});
  const [filter, setFilter] = useState<FleetFilter>("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [exportingStoreId, setExportingStoreId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const [clientName, setClientName] = useState("");
  const [clientUrl, setClientUrl] = useState("");
  const [adding, setAdding] = useState(false);

  const loadFleet = useCallback(async (key: string) => {
    setLoading(true);
    setError(null);
    try {
      const [me, storeList] = await Promise.all([
        getMyTenant(key),
        listStores(key, 100),
      ]);
      setTenant(me);
      setStores(storeList.items);

      const latestEntries = await Promise.all(
        storeList.items.map(async (s) => {
          try {
            const runs = await listStoreRuns(key, s.id, 1);
            return [s.id, runs[0]] as const;
          } catch {
            return [s.id, undefined] as const;
          }
        })
      );
      setLatestRunByStore(Object.fromEntries(latestEntries));
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Impossible de charger la flotte Agence.";
      setError(msg);
      if (msg.toLowerCase().includes("api key")) {
        setStoredApiKey(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (apiKey) {
      void loadFleet(apiKey);
    }
  }, [apiKey, loadFleet]);

  const filteredStores = useMemo(() => {
    return stores.filter((s) => {
      const matchesSearch =
        !query.trim() ||
        s.name.toLowerCase().includes(query.toLowerCase()) ||
        s.domain.toLowerCase().includes(query.toLowerCase());
      if (!matchesSearch) return false;

      if (filter === "incidents") {
        return (
          s.open_incidents_count > 0 || s.last_status === "incident_detected"
        );
      }
      if (filter === "healthy") {
        return s.last_status === "healthy" && s.open_incidents_count === 0;
      }
      if (filter === "isolated") {
        return (
          !s.is_active ||
          s.last_status === "password_protected" ||
          s.last_status === "bot_challenge"
        );
      }
      return true;
    });
  }, [stores, query, filter]);

  if (!apiKey) {
    return (
      <div className="px-4">
        <TenantAuthPanel
          defaultPlan="agency"
          title="Portail Agence Multi-Boutiques (jusqu'à 25 clients)"
        />
      </div>
    );
  }

  const incidentStoresCount = stores.filter(
    (s) => s.open_incidents_count > 0 || s.last_status === "incident_detected"
  ).length;
  const healthyStoresCount = stores.filter(
    (s) => s.last_status === "healthy" && s.open_incidents_count === 0
  ).length;
  const isolatedStoresCount = stores.filter(
    (s) =>
      s.last_status === "password_protected" ||
      s.last_status === "bot_challenge"
  ).length;

  async function handleQuickAdd(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!apiKey) return;
    setError(null);
    setInfo(null);
    setAdding(true);
    try {
      const created = await createStore(apiKey, {
        name: clientName.trim(),
        url: normalizeStoreUrlInput(clientUrl),
      });
      setClientName("");
      setClientUrl("");
      setInfo(`Boutique cliente « ${created.name} » ajoutée à la flotte.`);
      await loadFleet(apiKey);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Échec d'ajout de la boutique."
      );
    } finally {
      setAdding(false);
    }
  }

  async function handleScanStore(store: StoreItem): Promise<void> {
    if (!apiKey) return;
    setError(null);
    try {
      const run = await triggerStoreAudit(apiKey, store.id, false);
      setInfo(
        `Scan lancé pour ${store.name} (${store.domain}) — rapport /audit/${run.public_token}.`
      );
      await loadFleet(apiKey);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Impossible de lancer le scan."
      );
    }
  }

  async function handleExportStorePdf(store: StoreItem): Promise<void> {
    setError(null);
    const latestRun = latestRunByStore[store.id];
    if (!latestRun) {
      setError(
        `Aucun audit disponible pour ${store.name}. Lancez un premier scan avant d'exporter le PDF.`
      );
      return;
    }

    setExportingStoreId(store.id);
    try {
      const fullReport = await getPublicAuditReport(latestRun.public_token);
      const blob = await generateAuditPdfBlob(fullReport, tenant?.name);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      const safeDomain = store.domain.replace(/[^a-z0-9.-]/gi, "_");
      link.href = url;
      link.download = `Audit-Mars2027-${safeDomain}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de générer le PDF client."
      );
    } finally {
      setExportingStoreId(null);
    }
  }

  return (
    <div className="mx-auto max-w-7xl space-y-8 px-4 py-10 sm:px-6 lg:px-8">
      {/* Agency Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <div className="flex items-center gap-2.5">
            <Building2 className="h-6 w-6 text-indigo-500" />
            <h1 className="font-serif text-3xl font-normal tracking-tight text-[#12141c] sm:text-4xl">
              Centre de Contrôle Agence {tenant ? `— ${tenant.name}` : ""}
            </h1>
          </div>
          <p className="mt-1 text-sm text-[#5b6275]">
            Supervision multi-boutiques Shopify, conformité Script Tags 1er mars
            2027 et export PDF client co-brandé.
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={() => void loadFleet(apiKey)}
          disabled={loading}
        >
          <RefreshCw className="h-4 w-4" />
          Actualiser la flotte
        </Button>
      </div>

      {error ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      ) : null}

      {info ? (
        <div className="flex items-start gap-2 rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-900">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
          <span>{info}</span>
        </div>
      ) : null}

      {/* Fleet KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Flotte Cliente
            </div>
            <div className="mt-2 font-serif text-3xl text-[#12141c]">
              {stores.length} / {tenant?.max_stores ?? 25}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              En Alerte / Incident
            </div>
            <div className="mt-2 flex items-center justify-between">
              <span className="font-serif text-3xl text-rose-600">
                {incidentStoresCount}
              </span>
              <Badge tone={incidentStoresCount > 0 ? "danger" : "success"}>
                {incidentStoresCount > 0 ? "Prioritaire" : "0 alerte"}
              </Badge>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Boutiques Saines
            </div>
            <div className="mt-2 font-serif text-3xl text-emerald-600">
              {healthyStoresCount}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="text-xs font-medium uppercase tracking-wide text-[#5b6275]">
              Isolées (/password • Anti-Bot)
            </div>
            <div className="mt-2 font-serif text-3xl text-amber-600">
              {isolatedStoresCount}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Quick Add Client Store */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Plus className="h-4 w-4 text-indigo-500" />
            Enrôler une boutique cliente
          </CardTitle>
          <CardDescription>
            Ajoutez un store client pour activer les contrôles synthétiques et
            générer son rapport PDF Mars 2027.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={handleQuickAdd}
            className="flex flex-col gap-3 sm:flex-row"
          >
            <Input
              placeholder="Nom du client (ex: Cosmétiques Bio Paris)"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              required
            />
            <Input
              placeholder="https://boutique-client.fr"
              value={clientUrl}
              onChange={(e) => setClientUrl(e.target.value)}
              required
            />
            <Button type="submit" disabled={adding} className="shrink-0">
              {adding ? "Ajout…" : "Ajouter à la flotte"}
            </Button>
          </form>
        </CardContent>
      </Card>

      {/* Multi-Store Fleet Table + Filters */}
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  ["all", `Toutes (${stores.length})`],
                  ["incidents", `Incidents (${incidentStoresCount})`],
                  ["healthy", `Saines (${healthyStoresCount})`],
                  ["isolated", `Isolées / Pause`],
                ] as const
              ).map(([key, label]) => (
                <Button
                  key={key}
                  size="sm"
                  variant={filter === key ? "primary" : "outline"}
                  onClick={() => setFilter(key)}
                >
                  {label}
                </Button>
              ))}
            </div>

            <div className="relative w-full lg:w-72">
              <Search className="pointer-events-none absolute left-3.5 top-3 h-4 w-4 text-slate-400" />
              <Input
                aria-label="Rechercher un client ou domaine"
                placeholder="Rechercher client ou domaine…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="pl-10"
              />
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {filteredStores.length === 0 ? (
            <p className="py-10 text-center text-sm text-[#5b6275]">
              Aucune boutique cliente ne correspond aux critères sélectionnés.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200/80 text-xs uppercase text-[#5b6275]">
                    <th className="py-3 pr-4">Client &amp; Domaine</th>
                    <th className="px-4 py-3">Santé Checkout</th>
                    <th className="px-4 py-3">Script Tags 2027</th>
                    <th className="px-4 py-3">Cadence &amp; Dernier Scan</th>
                    <th className="pl-4 py-3 text-right">Actions &amp; PDF</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredStores.map((store) => {
                    const st = statusLabel(store.last_status);
                    const latestRun = latestRunByStore[store.id];
                    return (
                      <tr key={store.id}>
                        <td className="py-4 pr-4">
                          <div className="font-semibold text-[#12141c]">
                            {store.name}
                          </div>
                          <div className="text-xs text-[#5b6275]">
                            {store.domain}
                          </div>
                        </td>
                        <td className="px-4 py-4">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={st.tone}>{st.label}</Badge>
                            {store.open_incidents_count > 0 ? (
                              <Badge tone="danger">
                                {store.open_incidents_count} ouvert(s)
                              </Badge>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-4 py-4 text-xs">
                          {latestRun ? (
                            <Badge
                              tone={
                                latestRun.deprecated_script_tags_count > 0
                                  ? "warning"
                                  : "success"
                              }
                            >
                              {latestRun.deprecated_script_tags_count} tag(s)
                              2027
                            </Badge>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-4 py-4 text-xs text-[#5b6275]">
                          <div className="font-medium text-[#12141c]">
                            {formatIntervalLabel(store.check_interval_minutes)}
                          </div>
                          <div>{formatDateTime(store.last_checked_at)}</div>
                        </td>
                        <td className="pl-4 py-4">
                          <div className="flex justify-end gap-2">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => void handleScanStore(store)}
                            >
                              <Play className="h-3.5 w-3.5" />
                              Scanner
                            </Button>
                            {latestRun ? (
                              <Link
                                href={`/audit/${encodeURIComponent(
                                  latestRun.public_token
                                )}`}
                                className="inline-flex h-8 items-center gap-1 rounded-full border border-slate-200 bg-white px-3 text-xs font-medium text-[#12141c] hover:bg-slate-50"
                              >
                                WebM <ExternalLink className="h-3 w-3" />
                              </Link>
                            ) : null}
                            <Button
                              size="sm"
                              variant="primary"
                              disabled={
                                !latestRun || exportingStoreId === store.id
                              }
                              onClick={() => void handleExportStorePdf(store)}
                              title="Exporter le rapport PDF client co-brandé"
                            >
                              <FileDown className="h-3.5 w-3.5" />
                              <span>
                                {exportingStoreId === store.id
                                  ? "PDF…"
                                  : "PDF Client"}
                              </span>
                            </Button>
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
    </div>
  );
}

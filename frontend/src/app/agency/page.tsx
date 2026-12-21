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
import { AgencyBrandingCard } from "@/components/agency/agency-branding-card";
import { TeamMembersCard } from "@/components/agency/team-members-card";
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
import {
  createStore,
  getMyTenant,
  getStoreRunReport,
  listStores,
  triggerStoreAudit,
} from "@/lib/api";
import {
  clearAuthSession,
  useApiKey,
  useAuthSession,
} from "@/lib/auth-store";
import type { RunSummary, StoreItem, TenantProfile } from "@/lib/types";
import {
  formatDateTime,
  formatIntervalLabel,
  normalizeStoreUrlInput,
  statusLabel,
} from "@/lib/utils";

type FleetFilter = "all" | "incidents" | "healthy" | "isolated";

export default function AgencyFleetPage(): React.ReactElement {
  const apiKey = useApiKey();
  const session = useAuthSession();
  const isAuthenticated = session.authenticated || Boolean(apiKey);

  const [tenant, setTenant] = useState<TenantProfile | null>(null);
  const [stores, setStores] = useState<StoreItem[]>([]);
  const [filter, setFilter] = useState<FleetFilter>("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [exportingStoreId, setExportingStoreId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const [clientName, setClientName] = useState("");
  const [clientUrl, setClientUrl] = useState("");
  const [adding, setAdding] = useState(false);

  const loadFleet = useCallback(async (key: string | null) => {
    setLoading(true);
    setError(null);
    try {
      const [me, storeList] = await Promise.all([
        getMyTenant(key),
        listStores(key, 100, 0, true),
      ]);
      setTenant(me);
      setStores(storeList.items);
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Impossible de charger la flotte Agence.";
      setError(msg);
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

  useEffect(() => {
    if (isAuthenticated) void loadFleet(apiKey);
  }, [isAuthenticated, apiKey, loadFleet]);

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

  if (!isAuthenticated) {
    return (
      <TenantAuthPanel
        defaultPlan="agency"
        title="Portail Agence Multi-Boutiques (jusqu'à 10 boutiques incluses)"
      />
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
    if (!isAuthenticated) return;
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
    if (!isAuthenticated) return;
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
    const latestRun = store.latest_run;
    if (!latestRun) {
      setError(
        `Aucun audit disponible pour ${store.name}. Lancez un premier scan avant d'exporter le PDF.`
      );
      return;
    }

    if (!isAuthenticated) return;
    setExportingStoreId(store.id);
    try {
      const fullReport = await getStoreRunReport(
        apiKey,
        store.id,
        latestRun.id
      );
      const blob = await generateAuditPdfBlob(fullReport, {
        agencyName: tenant?.name,
        brandLogoUrl: tenant?.brand_logo_url,
        brandAccentColor: tenant?.brand_accent_color,
      });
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
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-[0.8px] text-[#9bb0a7]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#57d6a8] shadow-[0_0_9px_rgba(87,214,168,0.8)]" />
            Flotte Agence <span className="text-[#9bb0a7]">/</span> Supervision
            multi-boutiques
          </div>
          <div className="mt-2 flex items-center gap-2.5">
            <Building2 className="h-6 w-6 text-[#83f0bd]" />
            <h1 className="font-display text-3xl font-bold tracking-[-0.04em] text-[#f3f4fa]">
              Centre de Contrôle Agence {tenant ? `— ${tenant.name}` : ""}
            </h1>
          </div>
          <p className="mt-1 text-xs text-[#9bb0a7]">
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
          <RefreshCw className="h-3.5 w-3.5" />
          Actualiser la flotte
        </Button>
      </div>

      {error ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-[14px] border border-[#fb8294]/30 bg-[#c2405c]/15 p-3.5 text-xs text-[#f8b2be]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#fb8294]" />
          <span>{error}</span>
        </div>
      ) : null}

      {info ? (
        <div className="flex items-start gap-2 rounded-[14px] border border-[#56d6a8]/30 bg-[#2fa67e]/15 p-3.5 text-xs text-[#b5f2db]">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#6de0b5]" />
          <span>{info}</span>
        </div>
      ) : null}

      {/* Fleet KPIs */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Flotte Cliente
          </div>
          <div className="mt-2.5 font-display text-3xl font-bold text-[#f1f3fa]">
            {stores.length} / {tenant?.max_stores ?? 25}
          </div>
        </div>
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            En Alerte / Incident
          </div>
          <div className="mt-2.5 flex items-center justify-between">
            <span className="font-display text-3xl font-bold text-[#fb8294]">
              {incidentStoresCount}
            </span>
            <Badge tone={incidentStoresCount > 0 ? "danger" : "success"}>
              {incidentStoresCount > 0 ? "Prioritaire" : "0 alerte"}
            </Badge>
          </div>
        </div>
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Boutiques Saines
          </div>
          <div className="mt-2.5 font-display text-3xl font-bold text-[#59d6ac]">
            {healthyStoresCount}
          </div>
        </div>
        <div className="ss-panel p-4">
          <div className="text-[10px] font-bold uppercase tracking-wider text-[#929bb0]">
            Isolées (/password • Anti-Bot)
          </div>
          <div className="mt-2.5 font-display text-3xl font-bold text-[#f3c575]">
            {isolatedStoresCount}
          </div>
        </div>
      </div>

      {/* Quick Add Client Store */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <Plus className="h-4 w-4 text-[#83dff0]" />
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
            className="flex flex-col gap-2.5 sm:flex-row"
          >
            <Input
              aria-label="Nom de la boutique cliente"
              placeholder="Nom du client (ex: Cosmétiques Bio Paris)"
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              required
            />
            <Input
              aria-label="URL HTTPS de la boutique cliente"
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

      {/* Fleet Table + Filters */}
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  ["all", `Toutes (${stores.length})`],
                  ["incidents", `Incidents (${incidentStoresCount})`],
                  ["healthy", `Saines (${healthyStoresCount})`],
                  ["isolated", "Isolées / Pause"],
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
              <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-[#7e899f]" />
              <Input
                aria-label="Rechercher un client ou domaine"
                placeholder="Rechercher client ou domaine…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="pl-9"
              />
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {filteredStores.length === 0 ? (
            <p className="py-10 text-center text-xs text-[#7e899f]">
              Aucune boutique cliente ne correspond aux critères sélectionnés.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#a3afd3]/10 text-xs font-bold uppercase tracking-wider text-[#9bb0a7]">
                    <th className="py-2.5 pr-4">Client &amp; Domaine</th>
                    <th className="px-4 py-2.5">Santé Checkout</th>
                    <th className="px-4 py-2.5">Script Tags 2027</th>
                    <th className="px-4 py-2.5">Cadence &amp; Dernier Scan</th>
                    <th className="py-2.5 pl-4 text-right">
                      Actions &amp; PDF
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#a3afd3]/8">
                  {filteredStores.map((store) => {
                    const st = statusLabel(store.last_status);
                    const latestRun = store.latest_run;
                    return (
                      <tr
                        key={store.id}
                        className="transition-colors hover:bg-white/[0.02]"
                      >
                        <td className="py-3.5 pr-4">
                          <div className="font-semibold text-[#edf0f9]">
                            {store.name}
                          </div>
                          <div className="text-xs text-[#9bb0a7]">
                            {store.domain}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={st.tone}>{st.label}</Badge>
                            {store.open_incidents_count > 0 ? (
                              <Badge tone="danger">
                                {store.open_incidents_count} ouvert(s)
                              </Badge>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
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
                            <span className="text-[#68728b]">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-[11px] text-[#7e899f]">
                          <div className="font-medium text-[#c9d0df]">
                            {formatIntervalLabel(store.check_interval_minutes)}
                          </div>
                          <div>{formatDateTime(store.last_checked_at)}</div>
                        </td>
                        <td className="py-3.5 pl-4">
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
                                href={`/audit/${encodeURIComponent(latestRun.public_token)}`}
                                className="inline-flex h-8 items-center gap-1 rounded-[11px] border border-[var(--line)] bg-white/[0.03] px-3 text-xs font-semibold text-[#c9cfe0] hover:border-[var(--line-hi)] hover:text-white"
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
      {/* Pack Agence : Co-branding PDF & Gestion équipe */}
      <div className="grid gap-4 lg:grid-cols-2">
        <AgencyBrandingCard
          apiKey={apiKey}
          tenant={tenant}
          onUpdated={setTenant}
        />
        <TeamMembersCard apiKey={apiKey} />
      </div>
    </div>
  );
}

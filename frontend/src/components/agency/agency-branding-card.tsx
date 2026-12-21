"use client";

import React, { useEffect, useState } from "react";
import { Palette } from "lucide-react";
import { updateTenantBranding } from "@/lib/api";
import type { TenantProfile } from "@/lib/types";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

export function AgencyBrandingCard({
  apiKey,
  tenant,
  onUpdated,
}: {
  apiKey: string | null;
  tenant: TenantProfile | null;
  onUpdated: (updated: TenantProfile) => void;
}): React.ReactElement {
  const [logoUrl, setLogoUrl] = useState(tenant?.brand_logo_url ?? "");
  const [accentColor, setAccentColor] = useState(
    tenant?.brand_accent_color ?? "#0f172a"
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  useEffect(() => {
    setLogoUrl(tenant?.brand_logo_url ?? "");
    setAccentColor(tenant?.brand_accent_color ?? "#0f172a");
  }, [tenant?.brand_logo_url, tenant?.brand_accent_color]);

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setInfo(null);
    try {
      const updated = await updateTenantBranding(
        {
          brand_logo_url: logoUrl.trim() || "",
          brand_accent_color: accentColor.trim() || "",
        },
        apiKey
      );
      onUpdated(updated);
      setInfo(
        "Co-branding agence enregistré. Vos prochains PDF clients utiliseront ce logo et cette couleur d'accent."
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible d'enregistrer le branding agence."
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <Palette className="h-4 w-4 text-[#83f0bd]" />
          Co-branding PDF Agence (White-Label)
        </CardTitle>
        <CardDescription>
          Ajoutez votre logo HTTPS (validé Anti-SSRF) et votre couleur
          d&apos;accent pour personnaliser les rapports PDF livrés à vos clients
          Shopify.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-[1fr_180px]">
            <div>
              <label
                htmlFor="agency-brand-logo-url"
                className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
              >
                URL du logo agence (HTTPS)
              </label>
              <Input
                id="agency-brand-logo-url"
                type="url"
                placeholder="https://cdn.votre-agence.fr/logo.png"
                value={logoUrl}
                onChange={(e) => setLogoUrl(e.target.value)}
              />
            </div>

            <div>
              <label
                htmlFor="agency-brand-accent-color"
                className="mb-1.5 block text-xs font-semibold text-[#c9d8d0]"
              >
                Couleur d&apos;accent (Hex)
              </label>
              <div className="flex items-center gap-2">
                <input
                  aria-label="Sélecteur visuel de couleur d'accent"
                  type="color"
                  value={
                    /^#[0-9a-fA-F]{6}$/.test(accentColor)
                      ? accentColor
                      : "#0f172a"
                  }
                  onChange={(e) => setAccentColor(e.target.value)}
                  className="h-10 w-10 shrink-0 cursor-pointer rounded-[10px] border border-[var(--line)] bg-transparent p-0.5"
                />
                <Input
                  id="agency-brand-accent-color"
                  placeholder="#0f172a"
                  value={accentColor}
                  onChange={(e) => setAccentColor(e.target.value)}
                />
              </div>
            </div>
          </div>

          {error ? (
            <div
              role="alert"
              className="rounded-[12px] border border-[#fb8294]/30 bg-[#c2405c]/15 px-3 py-2 text-xs text-[#f8b2be]"
            >
              {error}
            </div>
          ) : null}

          {info ? (
            <div className="rounded-[12px] border border-[#56d6a8]/30 bg-[#2fa67e]/15 px-3 py-2 text-xs text-[#b5f2db]">
              {info}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-[#9bb0a7]">
              Aperçu PDF :{" "}
              <strong style={{ color: accentColor || "#83f0bd" }}>
                ScriptSentinel × {tenant?.name ?? "Votre Agence"}
              </strong>
            </span>
            <Button type="submit" size="sm" variant="primary" disabled={saving}>
              {saving ? "Validation…" : "Enregistrer le branding PDF"}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

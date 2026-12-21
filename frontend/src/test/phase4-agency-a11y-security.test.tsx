import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AgencyFleetPage from "@/app/agency/page";
import SecurityTrustPage from "@/app/security/page";
import { CspCollectorPanel } from "@/components/csp/csp-collector-panel";
import * as api from "@/lib/api";
import { setStoredApiKey } from "@/lib/auth-store";

describe("Phase 4 — Agency Branding, Team Roles, WCAG AA & Trust Page", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setStoredApiKey("ss_live_phase4_key");
  });

  it("renders /security Trust & RGPD page with zero-footprint commitments and security contact", () => {
    render(<SecurityTrustPage />);

    expect(
      screen.getByRole("heading", {
        name: /Sécurité, confidentialité et architecture Zero-Footprint/i,
      })
    ).toBeInTheDocument();
    expect(screen.getByText(/Arrêt strict avant paiement/i)).toBeInTheDocument();
    expect(screen.getByText(/Défense Anti-SSRF multi-couches/i)).toBeInTheDocument();
    expect(screen.getByText(/AES-256-GCM/i)).toBeInTheDocument();
    expect(screen.getByText(/Conformité RGPD & ePrivacy/i)).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /security@scriptsentinel\.io/i })
    ).toHaveAttribute("href", "mailto:security@scriptsentinel.io");
  });

  it("supports keyboard ArrowRight navigation on WCAG AA tablist in CspCollectorPanel", () => {
    render(
      <CspCollectorPanel
        rotating={false}
        onRotateToken={vi.fn()}
        overview={{
          store_id: "s-1",
          store_name: "Demo",
          domain: "demo.io",
          collector_url: "https://api.scriptsentinel.io/api/v1/csp/collect/tok",
          grouping_rule: "rule",
          csp_alert_threshold: 1,
          csp_alert_cooldown_minutes: 60,
          total_reports_received: 0,
          total_groups: 0,
          open_groups: 0,
          active_last_24h: 0,
          coverage: {
            observed_pages_count: 0,
            csp_reports_total: 0,
            last_csp_report_at: null,
            last_synthetic_scan_status: null,
            last_synthetic_scan_at: null,
            coverage_disclaimer: "disclaimer",
          },
          snippets: [
            {
              platform: "http",
              title: "HTTP",
              filename: "HTTP",
              language: "http",
              description: "desc http",
              code: "Header: http",
            },
            {
              platform: "cloudflare",
              title: "Cloudflare",
              filename: "_headers",
              language: "text",
              description: "desc cf",
              code: "Header: cf",
            },
          ],
        }}
      />
    );

    const httpTab = screen.getByRole("tab", { name: "En-têtes HTTP" });
    const cfTab = screen.getByRole("tab", { name: "Cloudflare" });
    expect(httpTab).toHaveAttribute("aria-selected", "true");
    expect(cfTab).toHaveAttribute("aria-selected", "false");

    fireEvent.keyDown(httpTab, { key: "ArrowRight" });
    expect(cfTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Header: cf")).toBeInTheDocument();
  });

  it("saves agency white-label PDF branding and invites a team member on /agency", async () => {
    vi.spyOn(api, "getMyTenant").mockResolvedValue({
      id: "t-ag",
      name: "Agence Nord",
      email: "lead@agencenord.fr",
      api_key_prefix: "ss_live_ag_",
      plan: "agency",
      max_stores: 10,
      check_interval_minutes: 60,
      subscription_status: "active",
      alert_email: "lead@agencenord.fr",
      slack_webhook_url: null,
      brand_logo_url: null,
      brand_accent_color: "#0f172a",
      is_active: true,
      created_at: "2026-12-21T00:00:00Z",
    });
    const listStoresSpy = vi.spyOn(api, "listStores").mockResolvedValue({
      total: 0,
      items: [],
    });
    vi.spyOn(api, "listTeamMembers").mockResolvedValue([
      {
        id: "u-owner",
        tenant_id: "t-ag",
        email: "lead@agencenord.fr",
        name: "Lead Owner",
        role: "owner",
        is_active: true,
        created_at: "2026-12-21T00:00:00Z",
      },
    ]);
    const brandingSpy = vi.spyOn(api, "updateTenantBranding").mockResolvedValue({
      id: "t-ag",
      name: "Agence Nord",
      email: "lead@agencenord.fr",
      api_key_prefix: "ss_live_ag_",
      plan: "agency",
      max_stores: 10,
      check_interval_minutes: 60,
      subscription_status: "active",
      alert_email: "lead@agencenord.fr",
      slack_webhook_url: null,
      brand_logo_url: "https://cdn.agencenord.fr/logo.png",
      brand_accent_color: "#2563eb",
      is_active: true,
      created_at: "2026-12-21T00:00:00Z",
    });
    const inviteSpy = vi.spyOn(api, "inviteTeamMember").mockResolvedValue({
      member: {
        id: "u-2",
        tenant_id: "t-ag",
        email: "camille@agencenord.fr",
        name: "Camille Ops",
        role: "viewer",
        is_active: true,
        created_at: "2026-12-21T00:10:00Z",
      },
      magic_link_sent: true,
      magic_link_preview: null,
    });

    render(<AgencyFleetPage />);

    await waitFor(() => {
      expect(listStoresSpy).toHaveBeenCalledWith("ss_live_phase4_key", 100, 0, true);
      expect(screen.getByText("Lead Owner")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/URL du logo agence/i), {
      target: { value: "https://cdn.agencenord.fr/logo.png" },
    });
    fireEvent.change(screen.getByLabelText(/Couleur d'accent \(Hex\)/i), {
      target: { value: "#2563eb" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: /Enregistrer le branding PDF/i })
    );

    await waitFor(() => {
      expect(brandingSpy).toHaveBeenCalledWith(
        {
          brand_logo_url: "https://cdn.agencenord.fr/logo.png",
          brand_accent_color: "#2563eb",
        },
        "ss_live_phase4_key"
      );
    });

    fireEvent.change(screen.getByLabelText(/Nom du collaborateur/i), {
      target: { value: "Camille Ops" },
    });
    fireEvent.change(screen.getByLabelText(/Email professionnel/i), {
      target: { value: "camille@agencenord.fr" },
    });
    fireEvent.change(screen.getByLabelText(/^Rôle$/i), {
      target: { value: "viewer" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Inviter$/i }));

    await waitFor(() => {
      expect(inviteSpy).toHaveBeenCalledWith(
        {
          name: "Camille Ops",
          email: "camille@agencenord.fr",
          role: "viewer",
        },
        "ss_live_phase4_key"
      );
    });
  });
});

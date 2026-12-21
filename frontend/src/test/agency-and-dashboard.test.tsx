import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AgencyFleetPage from "@/app/agency/page";
import ClientDashboardPage from "@/app/dashboard/page";
import * as api from "@/lib/api";
import { setStoredApiKey } from "@/lib/auth-store";

describe("Agency Multi-Store Fleet View", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setStoredApiKey("ss_live_agency_test_key");
    vi.spyOn(api, "listApiKeys").mockResolvedValue([]);
    vi.spyOn(api, "listTeamMembers").mockResolvedValue([]);
    vi.spyOn(api, "listAlertDestinations").mockResolvedValue([]);
  });

  it("renders multi-store fleet, filters by incident status, and searches by client domain", async () => {
    vi.spyOn(api, "getMyTenant").mockResolvedValue({
      id: "t-1",
      name: "Agence Étoile",
      email: "ops@etoile.agency",
      api_key_prefix: "ss_live_agency_",
      plan: "agency",
      max_stores: 25,
      check_interval_minutes: 15,
      subscription_status: "active",
      alert_email: "ops@etoile.agency",
      slack_webhook_url: null,
      is_active: true,
      created_at: "2026-12-14T10:00:00Z",
    });

    vi.spyOn(api, "listStores").mockResolvedValue({
      total: 2,
      items: [
        {
          id: "store-ok",
          tenant_id: "t-1",
          name: "Client Sain Bio",
          url: "https://client-sain.fr/",
          domain: "client-sain.fr",
          is_active: true,
          check_interval_minutes: 15,
          alert_email: null,
          slack_webhook_url: null,
          last_status: "healthy",
          last_checked_at: "2026-12-14T18:00:00Z",
          last_healthy_at: "2026-12-14T18:00:00Z",
          open_incidents_count: 0,
          created_at: "2026-12-14T10:00:00Z",
          updated_at: "2026-12-14T18:00:00Z",
        },
        {
          id: "store-alert",
          tenant_id: "t-1",
          name: "Client Luxe Hijack",
          url: "https://luxe-hijack.fr/",
          domain: "luxe-hijack.fr",
          is_active: true,
          check_interval_minutes: 15,
          alert_email: null,
          slack_webhook_url: null,
          last_status: "incident_detected",
          last_checked_at: "2026-12-14T18:05:00Z",
          last_healthy_at: null,
          open_incidents_count: 2,
          latest_run: {
            id: "run-latest",
            store_id: "store-alert",
            public_token: "tok_agency_1",
            trigger: "scheduled",
            status: "incident_detected",
            store_url: "https://luxe-hijack.fr/",
            store_domain: "luxe-hijack.fr",
            duration_ms: 1900,
            checkout_hijack_detected: true,
            duplicate_jquery_detected: false,
            deprecated_script_tags_count: 3,
            broken_scripts_count: 0,
            js_errors_count: 0,
            incidents_count: 2,
            mobile_ssim_score: 0.88,
            desktop_ssim_score: 0.99,
            visual_anomaly_detected: true,
            started_at: "2026-12-14T18:05:00Z",
            finished_at: "2026-12-14T18:05:02Z",
            created_at: "2026-12-14T18:05:00Z",
          },
          created_at: "2026-12-14T10:00:00Z",
          updated_at: "2026-12-14T18:05:00Z",
        },
      ],
    });

    const listRunsSpy = vi.spyOn(api, "listStoreRuns").mockResolvedValue([]);

    render(<AgencyFleetPage />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: /Agence Étoile/ })
      ).toBeInTheDocument();
      expect(screen.getByText("Client Sain Bio")).toBeInTheDocument();
      expect(screen.getByText("Client Luxe Hijack")).toBeInTheDocument();
      expect(screen.getByText("3 tag(s) 2027")).toBeInTheDocument();
    });
    expect(listRunsSpy).not.toHaveBeenCalled();

    // Filter to Incidents only
    fireEvent.click(screen.getByRole("button", { name: /Incidents \(1\)/i }));
    expect(screen.queryByText("Client Sain Bio")).not.toBeInTheDocument();
    expect(screen.getByText("Client Luxe Hijack")).toBeInTheDocument();

    // Reset filter and search by domain
    fireEvent.click(screen.getByRole("button", { name: /Toutes \(2\)/i }));
    fireEvent.change(screen.getByLabelText("Rechercher un client ou domaine"), {
      target: { value: "client-sain.fr" },
    });
    expect(screen.getByText("Client Sain Bio")).toBeInTheDocument();
    expect(screen.queryByText("Client Luxe Hijack")).not.toBeInTheDocument();
  });

  it("renders Client Dashboard, lists open incidents, and resolves an incident", async () => {
    vi.spyOn(api, "getMyTenant").mockResolvedValue({
      id: "t-client",
      name: "Maison Lumière",
      email: "ops@maison-lumiere.fr",
      api_key_prefix: "ss_live_client_",
      plan: "professional",
      max_stores: 5,
      check_interval_minutes: 60,
      subscription_status: "active",
      alert_email: "ops@maison-lumiere.fr",
      slack_webhook_url: null,
      is_active: true,
      created_at: "2026-12-14T10:00:00Z",
    });
    vi.spyOn(api, "getSubscriptionStatus").mockResolvedValue({
      tenant_id: "t-client",
      plan: "professional",
      subscription_status: "active",
      max_stores: 5,
      active_stores: 1,
      total_stores: 1,
      check_interval_minutes: 60,
      stripe_customer_id: "cus_123",
      stripe_subscription_id: "sub_123",
    });
    vi.spyOn(api, "listStores").mockResolvedValue({
      total: 1,
      items: [
        {
          id: "store-1",
          tenant_id: "t-client",
          name: "Boutique Officielle",
          url: "https://maison-lumiere.fr/",
          domain: "maison-lumiere.fr",
          is_active: true,
          check_interval_minutes: 60,
          alert_email: null,
          slack_webhook_url: null,
          last_status: "incident_detected",
          last_checked_at: "2026-12-14T18:00:00Z",
          last_healthy_at: null,
          open_incidents_count: 1,
          created_at: "2026-12-14T10:00:00Z",
          updated_at: "2026-12-14T18:00:00Z",
        },
      ],
    });
    vi.spyOn(api, "listStoreRuns").mockResolvedValue([]);
    vi.spyOn(api, "listStoreIncidents").mockResolvedValue([
      {
        id: "inc-open-1",
        run_id: "run-1",
        store_id: "store-1",
        incident_type: "script_hash_mutation",
        severity: "high",
        status: "open",
        viewport: "mobile",
        title: "Mutation SHA-256 Klaviyo",
        description: "Le digest SHA-256 du script tiers a changé.",
        evidence: {},
        ai_summary: null,
        ai_root_cause: null,
        ai_remediation_steps: [],
        ai_confidence: null,
        ai_provider: null,
        alert_sent_at: null,
        resolved_at: null,
        created_at: "2026-12-14T18:00:00Z",
      },
    ]);
    const resolveSpy = vi
      .spyOn(api, "updateIncidentStatus")
      .mockResolvedValue({
        id: "inc-open-1",
        run_id: "run-1",
        store_id: "store-1",
        incident_type: "script_hash_mutation",
        severity: "high",
        status: "resolved",
        viewport: "mobile",
        title: "Mutation SHA-256 Klaviyo",
        description: "Le digest SHA-256 du script tiers a changé.",
        evidence: {},
        ai_summary: null,
        ai_root_cause: null,
        ai_remediation_steps: [],
        ai_confidence: null,
        ai_provider: null,
        alert_sent_at: null,
        resolved_at: "2026-12-14T18:10:00Z",
        created_at: "2026-12-14T18:00:00Z",
      });

    render(<ClientDashboardPage />);

    await waitFor(() => {
      expect(screen.getByText("Mutation SHA-256 Klaviyo")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Résoudre" }));

    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith(
        "ss_live_agency_test_key",
        "store-1",
        "inc-open-1",
        "resolved"
      );
    });
  });

  it("distinguishes normal, bot_challenge, and incident runs, opens signed WebM proof, and shows Resend/Slack & grace banner", async () => {
    vi.spyOn(api, "getMyTenant").mockResolvedValue({
      id: "t-client",
      name: "Maison Lumière",
      email: "ops@maison-lumiere.fr",
      api_key_prefix: "ss_live_client_",
      plan: "professional",
      max_stores: 5,
      check_interval_minutes: 60,
      subscription_status: "past_due",
      alert_email: "ops@maison-lumiere.fr",
      slack_webhook_url: "https://hooks.slack.com/services/T0/B0/XX",
      resend_enabled: true,
      is_active: true,
      created_at: "2026-12-14T10:00:00Z",
    });
    vi.spyOn(api, "getSubscriptionStatus").mockResolvedValue({
      tenant_id: "t-client",
      plan: "professional",
      subscription_status: "past_due",
      max_stores: 5,
      active_stores: 1,
      total_stores: 1,
      check_interval_minutes: 60,
      monthly_runs_used: 42,
      monthly_runs_limit: 4000,
      video_retention_days: 30,
      grace_period_ends_at: "2026-12-27T10:00:00Z",
      in_grace_period: true,
      grace_period_expired: false,
      stripe_customer_id: "cus_123",
      stripe_subscription_id: "sub_123",
    });
    vi.spyOn(api, "listStores").mockResolvedValue({
      total: 1,
      items: [
        {
          id: "store-1",
          tenant_id: "t-client",
          name: "Boutique Officielle",
          url: "https://maison-lumiere.fr/",
          domain: "maison-lumiere.fr",
          is_active: true,
          check_interval_minutes: 60,
          alert_email: "secops@maison-lumiere.fr",
          slack_webhook_url: "https://hooks.slack.com/services/T0/B0/XX",
          last_status: "incident_detected",
          last_checked_at: "2026-12-14T18:00:00Z",
          last_healthy_at: null,
          open_incidents_count: 1,
          created_at: "2026-12-14T10:00:00Z",
          updated_at: "2026-12-14T18:00:00Z",
        },
      ],
    });
    vi.spyOn(api, "listStoreRuns").mockResolvedValue([
      {
        id: "run-ok",
        store_id: "store-1",
        public_token: "tok_ok",
        trigger: "scheduled",
        status: "healthy",
        store_url: "https://maison-lumiere.fr/",
        store_domain: "maison-lumiere.fr",
        duration_ms: 1200,
        checkout_hijack_detected: false,
        duplicate_jquery_detected: false,
        deprecated_script_tags_count: 0,
        broken_scripts_count: 0,
        js_errors_count: 0,
        incidents_count: 0,
        mobile_ssim_score: 0.99,
        desktop_ssim_score: 0.99,
        visual_anomaly_detected: false,
        has_video_mobile: false,
        has_video_desktop: false,
        started_at: "2026-12-14T16:00:00Z",
        finished_at: "2026-12-14T16:00:02Z",
        created_at: "2026-12-14T16:00:00Z",
      },
      {
        id: "run-bot",
        store_id: "store-1",
        public_token: "tok_bot",
        trigger: "scheduled",
        status: "bot_challenge",
        store_url: "https://maison-lumiere.fr/",
        store_domain: "maison-lumiere.fr",
        duration_ms: 800,
        checkout_hijack_detected: false,
        duplicate_jquery_detected: false,
        deprecated_script_tags_count: 0,
        broken_scripts_count: 0,
        js_errors_count: 0,
        incidents_count: 0,
        mobile_ssim_score: null,
        desktop_ssim_score: null,
        visual_anomaly_detected: false,
        has_video_mobile: false,
        has_video_desktop: false,
        started_at: "2026-12-14T17:00:00Z",
        finished_at: "2026-12-14T17:00:01Z",
        created_at: "2026-12-14T17:00:00Z",
      },
      {
        id: "run-inc",
        store_id: "store-1",
        public_token: "tok_inc",
        trigger: "scheduled",
        status: "incident_detected",
        store_url: "https://maison-lumiere.fr/",
        store_domain: "maison-lumiere.fr",
        duration_ms: 1900,
        checkout_hijack_detected: true,
        duplicate_jquery_detected: false,
        deprecated_script_tags_count: 1,
        broken_scripts_count: 0,
        js_errors_count: 0,
        incidents_count: 1,
        mobile_ssim_score: 0.85,
        desktop_ssim_score: 0.99,
        visual_anomaly_detected: true,
        has_video_mobile: true,
        has_video_desktop: false,
        started_at: "2026-12-14T18:00:00Z",
        finished_at: "2026-12-14T18:00:02Z",
        created_at: "2026-12-14T18:00:00Z",
      },
    ]);
    vi.spyOn(api, "listStoreIncidents").mockResolvedValue([]);
    const signedSpy = vi
      .spyOn(api, "getSignedArtifactUrl")
      .mockResolvedValue({
        artifact_kind: "video_mobile",
        url: "https://r2.private.test/video_mobile.webm?X-Amz-Signature=ok",
        expires_in: 900,
      });

    render(<ClientDashboardPage />);

    await waitFor(() => {
      expect(
        screen.getByText(/période de grâce de 7 jours active/i)
      ).toBeInTheDocument();
      expect(screen.getByText("Sain (0 anomalie)")).toBeInTheDocument();
      expect(
        screen.getByText("Protection anti-bot (Cloudflare)")
      ).toBeInTheDocument();
      expect(screen.getByText("Email Resend")).toBeInTheDocument();
      expect(screen.getByText("Webhook Slack")).toBeInTheDocument();
      expect(screen.getByText("HTTPS • hooks.slack.com")).toBeInTheDocument();
    });

    // Open authenticated WebM evidence modal
    fireEvent.click(screen.getByRole("button", { name: /Preuve \.webm/i }));

    await waitFor(() => {
      expect(signedSpy).toHaveBeenCalledWith(
        "ss_live_agency_test_key",
        "store-1",
        "run-inc",
        "video_mobile"
      );
      expect(
        screen.getByText(/Bucket R2 privé • accès vérifié/i)
      ).toBeInTheDocument();
    });
  });
});

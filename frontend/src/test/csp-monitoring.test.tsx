import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import CspMonitoringPage from "@/app/csp/page";
import * as api from "@/lib/api";
import { setStoredApiKey } from "@/lib/auth-store";

describe("CSP Monitoring Workspace (/csp)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setStoredApiKey("ss_live_csp_test_key");

    vi.spyOn(api, "listStores").mockResolvedValue({
      total: 1,
      items: [
        {
          id: "store-csp-1",
          tenant_id: "tenant-1",
          name: "Acme App Prod",
          url: "https://app.acme.io/",
          domain: "app.acme.io",
          is_active: true,
          check_interval_minutes: 60,
          alert_email: "secops@acme.io",
          slack_webhook_url: null,
          last_status: "healthy",
          last_checked_at: "2026-12-21T00:00:00Z",
          last_healthy_at: "2026-12-21T00:00:00Z",
          open_incidents_count: 0,
          created_at: "2026-12-20T10:00:00Z",
          updated_at: "2026-12-21T00:00:00Z",
        },
      ],
    });

    vi.spyOn(api, "getCspOverview").mockResolvedValue({
      store_id: "store-csp-1",
      store_name: "Acme App Prod",
      domain: "app.acme.io",
      collector_url: "https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123",
      grouping_rule: "directive effective + ressource bloquée normalisée + mode + domaine",
      csp_alert_threshold: 1,
      csp_alert_cooldown_minutes: 60,
      total_reports_received: 18,
      total_groups: 1,
      open_groups: 1,
      active_last_24h: 1,
      coverage: {
        observed_pages_count: 2,
        csp_reports_total: 18,
        last_csp_report_at: "2026-12-21T00:00:00Z",
        last_synthetic_scan_status: "healthy",
        last_synthetic_scan_at: "2026-12-21T00:00:00Z",
        coverage_disclaimer:
          "Les rapports CSP reflètent uniquement les violations observées dans le trafic réel et ne constituent pas un inventaire exhaustif.",
      },
      snippets: [
        {
          platform: "http",
          title: "En-têtes HTTP standards",
          filename: "HTTP Headers",
          language: "http",
          description: "Double support report-uri + report-to.",
          code: "Reporting-Endpoints: csp-endpoint=\"https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123\"",
        },
        {
          platform: "cloudflare",
          title: "Cloudflare Pages / Workers",
          filename: "public/_headers",
          language: "typescript",
          description: "En-têtes Cloudflare.",
          code: "/*\n  Reporting-Endpoints: csp-endpoint=\"...\"",
        },
        {
          platform: "vercel",
          title: "Vercel (vercel.json)",
          filename: "vercel.json",
          language: "json",
          description: "Configuration Vercel.",
          code: '{"headers":[]}',
        },
        {
          platform: "netlify",
          title: "Netlify (netlify.toml)",
          filename: "netlify.toml",
          language: "toml",
          description: "Configuration Netlify.",
          code: "[[headers]]",
        },
        {
          platform: "github_actions",
          title: "GitHub Actions — Contrôle de Pull Request CSP",
          filename: ".github/workflows/csp-check.yml",
          language: "yaml",
          description: "Analyse PR CSP.",
          code: "name: ScriptSentinel CSP PR Check",
        },
      ],
    });

    vi.spyOn(api, "listCspViolations").mockResolvedValue({
      total: 1,
      directives: ["script-src"],
      items: [
        {
          id: "grp-1",
          store_id: "store-csp-1",
          fingerprint: "fp123",
          grouping_key: "script-src | https://cdn.widget.io/v2.js | report | app.acme.io",
          effective_directive: "script-src",
          violated_directive: "script-src 'self'",
          blocked_resource: "https://cdn.widget.io/v2.js",
          blocked_host: "cdn.widget.io",
          disposition: "report",
          document_host: "app.acme.io",
          sample_document_path: "/billing",
          sample_source_file: "https://app.acme.io/main.js",
          sample_line_number: 14,
          sample_column_number: 2,
          sample_script_snippet: null,
          sample_report_format: "report-to",
          status: "new",
          triage_notes: null,
          occurrences_count: 18,
          first_seen_at: "2026-12-20T12:00:00Z",
          last_seen_at: "2026-12-21T00:00:00Z",
          last_alerted_at: "2026-12-20T12:00:05Z",
          last_alert_reason: "Nouvelle violation CSP détectée",
        },
      ],
    });

    vi.spyOn(api, "getCspCoverage").mockResolvedValue({
      summary: {
        observed_pages_count: 2,
        csp_reports_total: 18,
        last_csp_report_at: "2026-12-21T00:00:00Z",
        last_synthetic_scan_status: "healthy",
        last_synthetic_scan_at: "2026-12-21T00:00:00Z",
        coverage_disclaimer:
          "Les rapports CSP reflètent uniquement les violations observées dans le trafic réel et ne constituent pas un inventaire exhaustif.",
      },
      pages: [
        {
          id: "pg-1",
          normalized_url: "https://app.acme.io/billing",
          path: "/billing",
          source: "csp_report",
          violation_count: 18,
          first_seen_at: "2026-12-20T12:00:00Z",
          last_seen_at: "2026-12-21T00:00:00Z",
        },
      ],
    });

    vi.spyOn(api, "listAlertDestinations").mockResolvedValue([
      {
        id: "dest-1",
        store_id: "store-csp-1",
        channel: "teams",
        name: "Teams SecOps",
        target_host: "prod.logic.azure.com",
        target_hint: "https://prod.logic.azure.com/…a1b2",
        has_signing_secret: false,
        is_enabled: true,
        min_occurrences: 1,
        cooldown_minutes: 60,
        last_sent_at: "2026-12-20T12:00:05Z",
        last_status: "sent",
        last_error: null,
        last_reason: "Nouvelle violation CSP détectée",
        created_at: "2026-12-20T10:00:00Z",
        updated_at: "2026-12-20T12:00:05Z",
      },
    ]);

    vi.spyOn(api, "getGitHubIntegration").mockResolvedValue({
      store_id: "store-csp-1",
      configured: true,
      repository: "acme/web-app",
      default_branch: "main",
      monitored_paths: ["vercel.json", "public/_headers"],
      has_webhook_secret: true,
      is_enabled: true,
      webhook_url: "https://api.scriptsentinel.io/api/v1/integrations/github/webhook",
      github_token_configured: false,
      last_pr_number: 42,
      last_pr_status: "pass",
      last_pr_summary: "1 directive modifiée",
      last_checked_at: "2026-12-20T18:00:00Z",
    });

    vi.spyOn(api, "getCspPatchSuggestion").mockResolvedValue({
      store_id: "store-csp-1",
      domain: "app.acme.io",
      observed_mode: "enforce",
      enforce_header: "default-src 'self'; script-src 'self' 'nonce-<redacted>'; object-src 'none'; base-uri 'self'",
      report_only_header: null,
      reporting_endpoints: 'csp-endpoint="https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123"',
      captured_at: "2026-12-21T00:05:00Z",
      base_policy: "default-src 'self'; script-src 'self' 'nonce-<redacted>'; object-src 'none'; base-uri 'self'",
      suggested_policy:
        "default-src 'self'; script-src 'self' 'nonce-<redacted>' https://cdn.widget.io; object-src 'none'; base-uri 'self'; report-uri https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123; report-to csp-endpoint",
      has_changes: true,
      active_violations_considered: 2,
      already_covered_count: 0,
      proposed_additions: [
        {
          directive: "script-src",
          source_to_add: "https://cdn.widget.io",
          violation_group_id: "grp-1",
          occurrences_count: 18,
          reason: "Autorise uniquement l'origine `https://cdn.widget.io` observée 18× sur `script-src`.",
        },
      ],
      manual_actions: [
        {
          directive: "script-src",
          blocked_resource: "inline",
          violation_group_id: "grp-2",
          occurrences_count: 3,
          recommendation: "Évitez 'unsafe-inline' : utilisez un nonce ou un hash SHA-256.",
        },
      ],
      unified_diff:
        "- Content-Security-Policy: default-src 'self'; script-src 'self'\n+ Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.widget.io",
      analysis: {
        verdict: "pass",
        summary: "1 directive(s) CSP modifiée(s), 0 point(s) d'attention (PASS).",
        base_directives_count: 4,
        head_directives_count: 6,
        directive_changes: [
          {
            directive: "script-src",
            status: "modified",
            added_sources: ["https://cdn.widget.io"],
            removed_sources: [],
          },
        ],
        findings: [],
        markdown_comment: "## ScriptSentinel CSP Check",
      },
      pr_markdown: "## Patch CSP minimal proposé — Acme App Prod",
    });
  });

  it("renders grouped CSP violations, updates triage status, and navigates collector, alerts, GitHub PR check, and coverage tabs", async () => {
    const triageSpy = vi
      .spyOn(api, "updateCspViolationTriage")
      .mockResolvedValue({
        id: "grp-1",
        store_id: "store-csp-1",
        fingerprint: "fp123",
        grouping_key: "script-src | https://cdn.widget.io/v2.js | report | app.acme.io",
        effective_directive: "script-src",
        violated_directive: "script-src 'self'",
        blocked_resource: "https://cdn.widget.io/v2.js",
        blocked_host: "cdn.widget.io",
        disposition: "report",
        document_host: "app.acme.io",
        sample_document_path: "/billing",
        sample_source_file: "https://app.acme.io/main.js",
        sample_line_number: 14,
        sample_column_number: 2,
        sample_script_snippet: null,
        sample_report_format: "report-to",
        status: "expected",
        triage_notes: null,
        occurrences_count: 18,
        first_seen_at: "2026-12-20T12:00:00Z",
        last_seen_at: "2026-12-21T00:00:00Z",
        last_alerted_at: "2026-12-20T12:00:05Z",
        last_alert_reason: "Nouvelle violation CSP détectée",
      });

    const prCheckSpy = vi.spyOn(api, "runCspPrCheck").mockResolvedValue({
      verdict: "fail",
      summary: "1 directive(s) CSP modifiée(s), 1 point(s) d'attention (FAIL).",
      base_directives_count: 4,
      head_directives_count: 4,
      directive_changes: [
        {
          directive: "script-src",
          status: "modified",
          added_sources: ["'unsafe-inline'"],
          removed_sources: [],
        },
      ],
      findings: [
        {
          rule_id: "csp_added_unsafe_inline",
          severity: "critical",
          directive: "script-src",
          title: "Ajout de 'unsafe-inline' dans script-src",
          detail: "Autorise les scripts inline.",
          recommendation: "Utilisez un nonce.",
        },
      ],
      markdown_comment: "## ScriptSentinel CSP Check",
    });

    render(<CspMonitoringPage />);

    // Violations & triage tab
    await waitFor(() => {
      expect(screen.getByText("https://cdn.widget.io/v2.js")).toBeInTheDocument();
      expect(screen.getByText("18×")).toBeInTheDocument();
    });

    fireEvent.change(
      screen.getByLabelText("Statut de triage pour script-src"),
      { target: { value: "expected" } }
    );
    await waitFor(() => {
      expect(triageSpy).toHaveBeenCalledWith(
        "ss_live_csp_test_key",
        "store-csp-1",
        "grp-1",
        { status: "expected" }
      );
    });

    // Patch CSP & Prod tab
    const fetchPolicySpy = vi
      .spyOn(api, "fetchLiveCspPolicy")
      .mockResolvedValue({
        store_id: "store-csp-1",
        domain: "app.acme.io",
        observed_mode: "enforce",
        enforce_header: "default-src 'self'; script-src 'self' 'nonce-<redacted>'",
        report_only_header: null,
        reporting_endpoints: null,
        captured_at: "2026-12-21T00:10:00Z",
        base_policy: "default-src 'self'; script-src 'self' 'nonce-<redacted>'",
        suggested_policy:
          "default-src 'self'; script-src 'self' 'nonce-<redacted>' https://cdn.widget.io",
        has_changes: true,
        active_violations_considered: 2,
        already_covered_count: 0,
        proposed_additions: [
          {
            directive: "script-src",
            source_to_add: "https://cdn.widget.io",
            violation_group_id: "grp-1",
            occurrences_count: 18,
            reason: "Autorise uniquement l'origine https://cdn.widget.io",
          },
        ],
        manual_actions: [
          {
            directive: "script-src",
            blocked_resource: "inline",
            violation_group_id: "grp-2",
            occurrences_count: 3,
            recommendation: "Évitez 'unsafe-inline' : utilisez un nonce ou un hash SHA-256.",
          },
        ],
        unified_diff:
          "- Content-Security-Policy: default-src 'self'\n+ Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.widget.io",
        analysis: {
          verdict: "pass",
          summary: "PASS",
          base_directives_count: 2,
          head_directives_count: 2,
          directive_changes: [],
          findings: [],
          markdown_comment: "## ok",
        },
        pr_markdown: "## Patch CSP minimal proposé",
      });

    fireEvent.click(screen.getByRole("button", { name: /Patch CSP & Prod/i }));
    expect(
      screen.getByText(/Patch CSP minimal prêt pour Pull Request/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Actions manuelles requises/i)).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: /Capturer les en-têtes en prod/i })
    );
    await waitFor(() => {
      expect(fetchPolicySpy).toHaveBeenCalledWith(
        "ss_live_csp_test_key",
        "store-csp-1"
      );
    });

    // Collector & direct deploy snippets tab
    fireEvent.click(
      screen.getByRole("button", { name: /Collecteur & Déploiement/i })
    );
    expect(
      screen.getByText(
        "https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123"
      )
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cloudflare" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Vercel" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Netlify" })).toBeInTheDocument();

    // Team alerts tab
    fireEvent.click(screen.getByRole("button", { name: /Alertes Équipe/i }));
    expect(screen.getByText("Teams SecOps")).toBeInTheDocument();
    expect(screen.getByText(/Nouvelle violation CSP détectée/)).toBeInTheDocument();

    // GitHub PR check tab
    fireEvent.click(screen.getByRole("button", { name: /GitHub PR Check/i }));
    fireEvent.click(
      screen.getByRole("button", { name: /Analyser le diff CSP/i })
    );
    await waitFor(() => {
      expect(prCheckSpy).toHaveBeenCalled();
      expect(
        screen.getByText(/Ajout de 'unsafe-inline' dans script-src/i)
      ).toBeInTheDocument();
    });

    // Coverage tab with honest disclaimer
    fireEvent.click(
      screen.getByRole("button", { name: /Couverture observée/i })
    );
    expect(
      screen.getByText(/ne constituent pas un inventaire exhaustif/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText("https://app.acme.io/billing")
    ).toBeInTheDocument();
  });

  it("shows guided 3-step CSP onboarding checklist and sends a test violation when zero reports received", async () => {
    vi.spyOn(api, "getCspOverview").mockResolvedValue({
      store_id: "store-csp-1",
      store_name: "Acme App Prod",
      domain: "app.acme.io",
      collector_url: "https://api.scriptsentinel.io/api/v1/csp/collect/csp_in_demo123",
      grouping_rule: "directive effective + ressource bloquée normalisée + mode + domaine",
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
        last_synthetic_scan_status: "healthy",
        last_synthetic_scan_at: "2026-12-21T00:00:00Z",
        coverage_disclaimer: "Disclaimer test",
      },
      snippets: [
        {
          platform: "http",
          title: "En-têtes HTTP standards",
          filename: "HTTP Headers",
          language: "http",
          description: "Double support report-uri + report-to.",
          code: "Content-Security-Policy-Report-Only: default-src 'self'",
        },
      ],
    });
    vi.spyOn(api, "listCspViolations").mockResolvedValue({
      total: 0,
      directives: [],
      items: [],
    });
    const testViolationSpy = vi
      .spyOn(api, "sendTestCspViolation")
      .mockResolvedValue({
        accepted: 1,
        malformed: 0,
        ignored: 0,
        truncated: 0,
        new_groups: 1,
      });

    render(<CspMonitoringPage />);

    await waitFor(() => {
      expect(
        screen.getByText(/Pour boutiques Shopify Headless \/ Hydrogen ou proxifiées Cloudflare/i)
      ).toBeInTheDocument();
      expect(
        screen.getByText(/Démarrage guidé en 3 étapes/i)
      ).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole("button", { name: /Envoyer une violation CSP de test/i })
    );

    await waitFor(() => {
      expect(testViolationSpy).toHaveBeenCalledWith(
        "ss_live_csp_test_key",
        "store-csp-1"
      );
    });
  });
});

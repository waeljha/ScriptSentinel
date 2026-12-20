import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AuditReportView } from "@/components/audit-report-view";
import { getPublicAuditReport } from "@/lib/api";
import type { AiReadinessResult, PublicAuditReport } from "@/lib/types";
import { EMPTY_SHA256 } from "@/lib/utils";

vi.mock("@/lib/api", () => ({
  getPublicAuditReport: vi.fn(),
}));

const SAMPLE_AI_READINESS: AiReadinessResult = {
  status: "ok",
  robots_txt_status: 200,
  robots_bots: {
    GPTBot: "allowed",
    "OAI-SearchBot": "disallowed",
    PerplexityBot: "unspecified",
    "Google-Extended": "allowed",
  },
  llms_txt_status: 404,
  llms_txt_remediation_hint:
    "Add /llms.txt with your store name, canonical URL, product and category summaries, and key policies so AI crawlers can find authoritative storefront information.",
  structured_data: {
    Product: true,
    Offer: true,
    AggregateRating: false,
    BreadcrumbList: true,
  },
  dawn_os2_structured_data: true,
  mobile_ttfb_ms: 420,
};

const HIJACKED_REPORT: PublicAuditReport = {
  run_id: "run-001",
  public_token: "tok_hijack_2027",
  trigger: "public_audit",
  status: "incident_detected",
  store_url: "https://maison-lumiere.fr/",
  store_domain: "maison-lumiere.fr",
  progress_step: "complete",
  progress_percent: 100,
  ai_readiness: SAMPLE_AI_READINESS,
  partial_results: { ai_readiness: SAMPLE_AI_READINESS },
  expires_at: "2026-12-27T18:00:00Z",
  product_used_url: "https://maison-lumiere.fr/products/serum",
  duration_ms: 3200,
  checkout_hijack_detected: true,
  duplicate_jquery_detected: true,
  deprecated_script_tags_count: 1,
  broken_scripts_count: 1,
  js_errors_count: 0,
  incidents_count: 1,
  consensus_retested: true,
  consensus_confirmed: true,
  mobile_ssim_score: 0.78,
  desktop_ssim_score: 0.99,
  visual_anomaly_detected: true,
  video_mobile_url: "https://cdn.scriptsentinel.io/public/audits/tok_hijack_2027/video_mobile.webm",
  video_desktop_url: "https://cdn.scriptsentinel.io/public/audits/tok_hijack_2027/video_desktop.webm",
  screenshot_mobile_url: "https://cdn.scriptsentinel.io/public/audits/tok_hijack_2027/shot_mobile.png",
  screenshot_desktop_url: null,
  diff_mobile_url: "https://cdn.scriptsentinel.io/public/audits/tok_hijack_2027/diff_mobile.png",
  diff_desktop_url: null,
  deprecated_script_tags: [
    {
      id: "snap-1",
      url: "https://cdn.judge.me/widget.js?shop=maison-lumiere.myshopify.com",
      canonical_url: "https://cdn.judge.me/widget.js?shop=maison-lumiere.myshopify.com",
      hostname: "cdn.judge.me",
      viewport: "mobile",
      status_code: 200,
      sha256: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
      previous_sha256: null,
      hash_changed: true,
      size_bytes: 12000,
      is_third_party: true,
      is_script_tag_2027: true,
      shop_param: "maison-lumiere.myshopify.com",
      is_broken: false,
      app_name: "Judge.me",
      app_category: "Product Reviews",
      migration_hint: "Activer Judge.me App Embed dans Theme Editor.",
    },
  ],
  broken_scripts: [],
  scripts: [
    {
      id: "snap-1",
      url: "https://cdn.judge.me/widget.js?shop=maison-lumiere.myshopify.com",
      canonical_url: "https://cdn.judge.me/widget.js?shop=maison-lumiere.myshopify.com",
      hostname: "cdn.judge.me",
      viewport: "mobile",
      status_code: 200,
      sha256: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
      previous_sha256: null,
      hash_changed: true,
      size_bytes: 12000,
      is_third_party: true,
      is_script_tag_2027: true,
      shop_param: "maison-lumiere.myshopify.com",
      is_broken: false,
      app_name: "Judge.me",
      app_category: "Product Reviews",
      migration_hint: "Activer Judge.me App Embed dans Theme Editor.",
    },
  ],
  incidents: [
    {
      id: "inc-1",
      run_id: "run-001",
      store_id: null,
      incident_type: "checkout_hijacking",
      severity: "critical",
      status: "open",
      viewport: "mobile",
      title: "Checkout Hijacking vers fake-checkout.top",
      description: "Redirection interceptée hors de la whitelist Shopify.",
      evidence: { hostname: "fake-checkout.top" },
      ai_summary: null,
      ai_root_cause: null,
      ai_remediation_steps: [],
      ai_confidence: 0.9,
      ai_provider: "deterministic_fallback",
      alert_sent_at: null,
      resolved_at: null,
      created_at: "2026-12-14T18:00:00Z",
    },
  ],
  ai_diagnosis: {
    executive_summary: "Redirection critique du bouton Checkout vers fake-checkout.top.",
    business_impact: "Risque immédiat de vol de paiement (Magecart).",
    root_cause: "Écouteur JS malveillant sur le formulaire /cart.",
    severity_assessment: "critical",
    affected_apps: ["Judge.me", "fake-checkout.top"],
    remediation_steps: ["Auditer theme.liquid", "Révoquer les tokens suspects"],
    script_tag_2027_action_plan: ["Migrer Judge.me vers Theme App Extension"],
    confidence: 0.92,
    provider: "deterministic_fallback",
    used_fallback: true,
    invoked_ai: false,
  },
  report_payload: {
    viewports: [
      {
        viewport: "mobile",
        width: 390,
        height: 844,
        status: "incident_detected",
        final_checkout_url: "https://fake-checkout.top/pay",
        checkout_hijack_detected: true,
        checkout_redirect_chain: [
          {
            url: "https://fake-checkout.top/pay",
            hostname: "fake-checkout.top",
            whitelisted: false,
            reason: "unauthorized_external_domain",
            status_code: 302,
          },
        ],
        jquery_versions: ["3.6.0", "1.12.4"],
        duplicate_jquery_detected: true,
        duration_ms: 1800,
        steps: [
          {
            step: "home",
            success: true,
            url: "https://maison-lumiere.fr/",
            duration_ms: 400,
            error: null,
          },
          {
            step: "checkout",
            success: false,
            url: "https://fake-checkout.top/pay",
            duration_ms: 600,
            error: "Hijack bloqué",
          },
        ],
      },
    ],
  },
  error_message: null,
  started_at: "2026-12-14T18:00:00Z",
  finished_at: "2026-12-14T18:00:03Z",
  created_at: "2026-12-14T18:00:00Z",
};

describe("AuditReportView (/audit/[token])", () => {
  it("polls live progress and renders AI readiness (ai_readiness.py contract) during scan", async () => {
    const runningReport: PublicAuditReport = {
      ...HIJACKED_REPORT,
      status: "running",
      progress_step: "mobile_scan",
      progress_percent: 30,
      ai_readiness: SAMPLE_AI_READINESS,
      partial_results: { ai_readiness: SAMPLE_AI_READINESS },
    };
    vi.mocked(getPublicAuditReport).mockResolvedValueOnce(runningReport);

    render(
      <AuditReportView
        token="tok_hijack_2027"
        initialReport={{
          ...runningReport,
          progress_step: "product_discovery",
          progress_percent: 15,
          ai_readiness: null,
          partial_results: { ai_readiness: null },
        }}
      />
    );

    expect(await screen.findByText("AI Readiness")).toBeInTheDocument();
    expect(
      screen.getAllByText("Scan mobile · 390 × 844").length
    ).toBeGreaterThan(0);
    expect(screen.getByText("420 ms")).toBeInTheDocument();
    expect(screen.getByText("Dawn / OS 2.0 natif")).toBeInTheDocument();
    expect(screen.getByText("BLOQUÉ")).toBeInTheDocument();
    expect(screen.getByText("NON SPÉCIFIÉ")).toBeInTheDocument();
    await waitFor(() => {
      expect(getPublicAuditReport).toHaveBeenCalledWith("tok_hijack_2027");
    });
  });

  it("renders WebM player, Checkout Hijacking evidence, March 2027 Script Tags, and viewport switcher", () => {
    render(
      <AuditReportView
        token="tok_hijack_2027"
        initialReport={HIJACKED_REPORT}
      />
    );

    expect(screen.getByText("maison-lumiere.fr")).toBeInTheDocument();
    expect(screen.getByText("ALERTE CHECKOUT HIJACKING")).toBeInTheDocument();

    // WebM Video Player switches between mobile & desktop URLs
    const video = screen.getByTestId("webm-video-player") as HTMLVideoElement;
    expect(video.src).toContain("video_mobile.webm");

    fireEvent.click(screen.getByText("Desktop (1280×800)"));
    const desktopVideo = screen.getByTestId(
      "webm-video-player"
    ) as HTMLVideoElement;
    expect(desktopVideo.src).toContain("video_desktop.webm");

    // March 1, 2027 Script Tags table & AI diagnosis
    expect(
      screen.getAllByText(/Judge\.me/).length
    ).toBeGreaterThanOrEqual(1);
    expect(
      screen.getByText("Activer Judge.me App Embed dans Theme Editor.")
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Redirection critique du bouton Checkout/)
    ).toBeInTheDocument();
    expect(screen.getByText("AI Readiness")).toBeInTheDocument();
    expect(screen.getByText("GPTBot")).toBeInTheDocument();
    expect(screen.getByText("420 ms")).toBeInTheDocument();
  });

  it("renders clean isolation notice for /password stores without raising false outage alerts", () => {
    const isolatedReport: PublicAuditReport = {
      ...HIJACKED_REPORT,
      status: "password_protected",
      checkout_hijack_detected: false,
      incidents_count: 0,
      incidents: [],
      ai_diagnosis: null,
    };

    render(
      <AuditReportView
        token="tok_pwd_isolated"
        initialReport={isolatedReport}
      />
    );

    expect(
      screen.getByText("Boutique protégée par mot de passe (/password)")
    ).toBeInTheDocument();
    expect(
      screen.queryByText("ALERTE CHECKOUT HIJACKING")
    ).not.toBeInTheDocument();
  });

  it("deduplicates multi-script apps, excludes cdn.shopify.com, formats EMPTY_SHA256, and separates affected_apps pills", () => {
    const kalosReport: PublicAuditReport = {
      ...HIJACKED_REPORT,
      store_domain: "kalos-france.com",
      checkout_hijack_detected: false,
      broken_scripts_count: 0,
      deprecated_script_tags_count: 1,
      deprecated_script_tags: [
        {
          id: "native-1",
          url: "https://cdn.shopify.com/shopifycloud/trekkie.js?shop=kalos-france.myshopify.com",
          canonical_url: "https://cdn.shopify.com/shopifycloud/trekkie.js?shop=kalos-france.myshopify.com",
          hostname: "cdn.shopify.com",
          viewport: "mobile",
          status_code: 200,
          sha256: "1111111111111111111111111111111111111111111111111111111111111111",
          previous_sha256: null,
          hash_changed: false,
          size_bytes: 9000,
          is_third_party: false,
          is_script_tag_2027: true,
          shop_param: "kalos-france.myshopify.com",
          is_broken: false,
          app_name: null,
          app_category: null,
          migration_hint: null,
        },
        {
          id: "tp-1",
          url: "https://ecommplugins-scripts.trustpilot.com/v2/tp.js?shop=kalos-france.myshopify.com",
          canonical_url: "https://ecommplugins-scripts.trustpilot.com/v2/tp.js?shop=kalos-france.myshopify.com",
          hostname: "ecommplugins-scripts.trustpilot.com",
          viewport: "mobile",
          status_code: 200,
          sha256: EMPTY_SHA256,
          previous_sha256: null,
          hash_changed: false,
          size_bytes: 0,
          is_third_party: true,
          is_script_tag_2027: true,
          shop_param: "kalos-france.myshopify.com",
          is_broken: false,
          app_name: null,
          app_category: null,
          migration_hint: null,
        },
        {
          id: "tp-2",
          url: "https://widget.trustpilot.com/bootstrap/v5/tp.js?shop=kalos-france.myshopify.com",
          canonical_url: "https://widget.trustpilot.com/bootstrap/v5/tp.js?shop=kalos-france.myshopify.com",
          hostname: "widget.trustpilot.com",
          viewport: "desktop",
          status_code: 200,
          sha256: EMPTY_SHA256,
          previous_sha256: null,
          hash_changed: false,
          size_bytes: 0,
          is_third_party: true,
          is_script_tag_2027: true,
          shop_param: "kalos-france.myshopify.com",
          is_broken: false,
          app_name: "Trustpilot",
          app_category: "Reviews",
          migration_hint: "Migrer Trustpilot vers Theme App Extension.",
        },
      ],
      scripts: [
        {
          id: "tp-1",
          url: "https://ecommplugins-scripts.trustpilot.com/v2/tp.js?shop=kalos-france.myshopify.com",
          canonical_url: "https://ecommplugins-scripts.trustpilot.com/v2/tp.js?shop=kalos-france.myshopify.com",
          hostname: "ecommplugins-scripts.trustpilot.com",
          viewport: "mobile",
          status_code: 200,
          sha256: EMPTY_SHA256,
          previous_sha256: null,
          hash_changed: false,
          size_bytes: 0,
          is_third_party: true,
          is_script_tag_2027: true,
          shop_param: "kalos-france.myshopify.com",
          is_broken: false,
          app_name: "Trustpilot",
          app_category: "Reviews",
          migration_hint: null,
        },
      ],
      incidents: [
        {
          id: "stale-broken",
          run_id: "run-001",
          store_id: null,
          incident_type: "broken_third_party_script",
          severity: "medium",
          status: "open",
          viewport: "mobile",
          title: "1 Broken Third-Party Script(s) Detected",
          description: "Stale orphan incident",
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
      ],
      ai_diagnosis: {
        ...HIJACKED_REPORT.ai_diagnosis!,
        affected_apps: ["cdn.shopify.com", "Weglot Translate", "Trustpilot"],
      },
    };

    render(<AuditReportView token="tok_kalos" initialReport={kalosReport} />);

    // 1. Trustpilot deduplicated into 1 application with 2 JS files; cdn.shopify.com excluded
    expect(screen.getByText("1 application(s) à migrer")).toBeInTheDocument();
    expect(screen.getByText("2 fichiers JS")).toBeInTheDocument();
    expect(screen.queryByText("cdn.shopify.com")).not.toBeInTheDocument();

    // 2. Empty SHA-256 buffer displays "Payload vide / bloqué" instead of e3b0c44298…
    expect(
      screen.getAllByText("Payload vide / bloqué").length
    ).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/e3b0c44298/)).not.toBeInTheDocument();

    // 3. Stale broken-script incident hidden when broken_scripts_count === 0
    expect(
      screen.queryByText("1 Broken Third-Party Script(s) Detected")
    ).not.toBeInTheDocument();

    // 4. Affected apps rendered as separated list items without concatenating text
    const pillList = screen.getByRole("list", {
      name: "Domaines et applications concernés",
    });
    expect(pillList.textContent).toContain("Weglot Translate, Trustpilot");
  });
});

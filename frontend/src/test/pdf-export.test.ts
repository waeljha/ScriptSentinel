import { describe, expect, it } from "vitest";
import { generateAuditPdfBlob } from "@/components/pdf/pdf-download-button";
import type { PublicAuditReport } from "@/lib/types";

const SAMPLE_REPORT: PublicAuditReport = {
  run_id: "run-pdf-1",
  public_token: "tok_pdf_test",
  trigger: "scheduled",
  status: "incident_detected",
  store_url: "https://boutique-test.fr/",
  store_domain: "boutique-test.fr",
  product_used_url: "https://boutique-test.fr/products/creme",
  duration_ms: 2100,
  checkout_hijack_detected: false,
  duplicate_jquery_detected: false,
  deprecated_script_tags_count: 1,
  broken_scripts_count: 0,
  js_errors_count: 0,
  incidents_count: 1,
  consensus_retested: true,
  consensus_confirmed: true,
  mobile_ssim_score: 0.96,
  desktop_ssim_score: 0.99,
  visual_anomaly_detected: false,
  video_mobile_url: null,
  video_desktop_url: null,
  screenshot_mobile_url: null,
  screenshot_desktop_url: null,
  diff_mobile_url: null,
  diff_desktop_url: null,
  deprecated_script_tags: [
    {
      id: "snap-pdf-1",
      url: "https://static.klaviyo.com/onsite/js/klaviyo.js?shop=boutique-test.myshopify.com",
      canonical_url:
        "https://static.klaviyo.com/onsite/js/klaviyo.js?shop=boutique-test.myshopify.com",
      hostname: "static.klaviyo.com",
      viewport: "mobile",
      status_code: 200,
      sha256: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      previous_sha256: null,
      hash_changed: false,
      size_bytes: 6400,
      is_third_party: true,
      is_script_tag_2027: true,
      shop_param: "boutique-test.myshopify.com",
      is_broken: false,
      app_name: "Klaviyo",
      app_category: "Email & SMS",
      migration_hint: "Activer Klaviyo App Embed avant le 1er mars 2027.",
    },
  ],
  broken_scripts: [],
  scripts: [],
  incidents: [
    {
      id: "inc-pdf-1",
      run_id: "run-pdf-1",
      store_id: "store-1",
      incident_type: "script_tag_2027_deprecated",
      severity: "medium",
      status: "open",
      viewport: "mobile",
      title: "Script Tag 2027 détecté : Klaviyo",
      description: "Script legacy ?shop= détecté.",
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
    executive_summary: "1 Script Tag déprécié pour l'échéance du 1er mars 2027.",
    business_impact: "Arrêt du script après le 01/03/2027.",
    root_cause: "Injection Klaviyo via API ScriptTag legacy.",
    severity_assessment: "medium",
    affected_apps: ["Klaviyo"],
    remediation_steps: ["Migrer Klaviyo vers Theme App Extension."],
    script_tag_2027_action_plan: ["Activer App Embed Klaviyo."],
    confidence: 0.9,
    provider: "deterministic_fallback",
    used_fallback: true,
    invoked_ai: false,
  },
  report_payload: {},
  error_message: null,
  started_at: "2026-12-14T18:00:00Z",
  finished_at: "2026-12-14T18:00:02Z",
  created_at: "2026-12-14T18:00:00Z",
};

describe("Agency PDF Exporter (@react-pdf/renderer)", () => {
  it("generates a non-empty PDF binary blob for a client store report", async () => {
    const blob = await generateAuditPdfBlob(SAMPLE_REPORT, "Agence Horizon");
    expect(blob).toBeInstanceOf(Blob);
    expect(blob.size).toBeGreaterThan(500);
  }, 15000);
});

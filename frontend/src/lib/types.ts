/**
 * TypeScript contracts mirroring ScriptSentinel FastAPI Pydantic v2 schemas.
 */

export type PlanTier = "free" | "starter" | "professional" | "agency";

export type RunStatus =
  | "pending"
  | "running"
  | "healthy"
  | "incident_detected"
  | "password_protected"
  | "bot_challenge"
  | "error";

export type IncidentSeverity = "critical" | "high" | "medium" | "low";

export type IncidentStatus = "open" | "acknowledged" | "resolved";

export type AuditProgressStep =
  | "queued"
  | "product_discovery"
  | "mobile_scan"
  | "desktop_scan"
  | "analysis"
  | "complete"
  | "failed";

export type AiBotName =
  | "GPTBot"
  | "OAI-SearchBot"
  | "PerplexityBot"
  | "Google-Extended";

export type AiBotAccessStatus =
  | "allowed"
  | "disallowed"
  | "unspecified"
  | "unknown";

export interface AiReadinessResult {
  status: "ok" | "unavailable";
  robots_txt_status: number | null;
  robots_bots: Record<AiBotName, AiBotAccessStatus>;
  llms_txt_status: number | null;
  llms_txt_remediation_hint: string | null;
  structured_data: Record<string, boolean>;
  dawn_os2_structured_data: boolean;
  mobile_ttfb_ms: number | null;
  error?: string | null;
}

export interface PublicAuditPartialResults {
  ai_readiness: AiReadinessResult | null;
}

export interface PublicAuditCreateResponse {
  run_id: string;
  public_token: string;
  status: RunStatus;
  store_url: string;
  store_domain: string;
  report_url: string;
  deduplicated: boolean;
  expires_at: string | null;
  created_at: string;
}

export interface ScriptSnapshotItem {
  id: string;
  url: string;
  canonical_url: string;
  hostname: string;
  viewport: "mobile" | "desktop";
  status_code: number | null;
  sha256: string | null;
  previous_sha256: string | null;
  hash_changed: boolean;
  size_bytes: number;
  is_third_party: boolean;
  is_script_tag_2027: boolean;
  shop_param: string | null;
  is_broken: boolean;
  app_name: string | null;
  app_category: string | null;
  migration_hint: string | null;
}

export interface DeprecatedScriptTagAppItem {
  group_key: string;
  app_name: string | null;
  root_domain: string;
  app_category: string | null;
  hostnames: string[];
  script_urls: string[];
  scripts_count: number;
  viewports: string[];
  sha256: string | null;
  hash_changed: boolean;
  shop_param: string | null;
  migration_hint: string | null;
}

export interface IncidentItem {
  id: string;
  run_id: string;
  store_id: string | null;
  incident_type: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  viewport: string | null;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  ai_summary: string | null;
  ai_root_cause: string | null;
  ai_remediation_steps: string[];
  ai_confidence: number | null;
  ai_provider: string | null;
  alert_sent_at: string | null;
  resolved_at: string | null;
  created_at: string;
}

export interface CheckoutRedirectHop {
  url: string;
  hostname: string;
  whitelisted: boolean;
  reason: string;
  status_code: number | null;
}

export interface FunnelStepTelemetry {
  step: "home" | "product" | "add_to_cart" | "checkout";
  success: boolean;
  url: string | null;
  duration_ms: number;
  error: string | null;
}

export interface ViewportTelemetry {
  viewport: "mobile" | "desktop";
  width: number;
  height: number;
  status: RunStatus;
  final_checkout_url: string | null;
  checkout_hijack_detected: boolean;
  hijack_target_host?: string | null;
  checkout_redirect_chain: CheckoutRedirectHop[];
  jquery_versions: string[];
  duplicate_jquery_detected: boolean;
  duration_ms: number;
  steps: FunnelStepTelemetry[];
}

export interface JSErrorTelemetry {
  message: string;
  name?: string | null;
  stack?: string | null;
  source?: string;
  step: string;
  viewport: string;
  timestamp?: string;
}

export interface ScriptHashMutationTelemetry {
  canonical_url: string;
  current_url: string;
  hostname: string;
  viewport: string;
  previous_sha256: string;
  current_sha256: string;
  previous_size_bytes: number;
  current_size_bytes: number;
  size_delta_bytes: number;
  is_third_party: boolean;
  is_script_tag_2027: boolean;
  app_name: string | null;
  severity: IncidentSeverity;
}

export interface SecurityDiffPayload {
  has_baseline: boolean;
  mutations: ScriptHashMutationTelemetry[];
  added_third_party_scripts: Array<{
    canonical_url: string;
    url: string;
    hostname: string;
    viewport: string;
    app_name: string | null;
  }>;
  removed_third_party_scripts: Array<{
    canonical_url: string;
    url: string;
    hostname: string;
    app_name: string | null;
  }>;
  newly_broken_urls: string[];
}

export interface VisualDiffPayload {
  ssim_score: number;
  threshold: number;
  is_anomaly: boolean;
  changed_area_ratio: number;
  baseline_size: [number, number];
  current_size: [number, number];
  dimensions_resized: boolean;
}

export interface ReportPayload {
  isolated_state?: string;
  hijack_target_host?: string | null;
  deprecated_script_tag_apps?: DeprecatedScriptTagAppItem[];
  deprecated_script_tags_files_count?: number;
  viewports?: ViewportTelemetry[];
  js_errors?: JSErrorTelemetry[];
  security_diff?: SecurityDiffPayload | null;
  visual_diffs?: Record<string, VisualDiffPayload>;
}

export interface AIDiagnosisPayload {
  executive_summary: string;
  business_impact: string;
  root_cause: string;
  severity_assessment: IncidentSeverity;
  affected_apps: string[];
  remediation_steps: string[];
  script_tag_2027_action_plan: string[];
  confidence: number;
  provider: string;
  used_fallback: boolean;
  invoked_ai: boolean;
}

export interface PublicAuditReport {
  run_id: string;
  public_token: string;
  trigger: string;
  status: RunStatus;
  store_url: string;
  store_domain: string;
  product_used_url: string | null;
  duration_ms: number;

  checkout_hijack_detected: boolean;
  hijack_target_host?: string | null;
  duplicate_jquery_detected: boolean;
  deprecated_script_tags_count: number;
  deprecated_script_tags_files_count?: number;
  broken_scripts_count: number;
  js_errors_count: number;
  incidents_count: number;
  consensus_retested: boolean;
  consensus_confirmed: boolean;

  mobile_ssim_score: number | null;
  desktop_ssim_score: number | null;
  visual_anomaly_detected: boolean;

  video_mobile_url: string | null;
  video_desktop_url: string | null;
  screenshot_mobile_url: string | null;
  screenshot_desktop_url: string | null;
  diff_mobile_url: string | null;
  diff_desktop_url: string | null;

  deprecated_script_tags: ScriptSnapshotItem[];
  deprecated_script_tag_apps?: DeprecatedScriptTagAppItem[];
  broken_scripts: ScriptSnapshotItem[];
  scripts: ScriptSnapshotItem[];
  incidents: IncidentItem[];
  ai_diagnosis: AIDiagnosisPayload | null;
  ai_readiness?: AiReadinessResult | null;
  report_payload: ReportPayload;
  partial_results?: PublicAuditPartialResults;
  progress_step?: AuditProgressStep;
  progress_percent?: number;
  error_message: string | null;

  expires_at?: string | null;
  started_at: string;
  finished_at: string | null;
  created_at: string;
}

export interface TenantProfile {
  id: string;
  name: string;
  email: string;
  api_key_prefix: string;
  plan: PlanTier;
  max_stores: number;
  check_interval_minutes: number;
  subscription_status: string;
  alert_email: string | null;
  slack_webhook_url: string | null;
  is_active: boolean;
  created_at: string;
}

export interface TenantCreateResponse extends TenantProfile {
  api_key: string;
}

export interface StoreItem {
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  domain: string;
  is_active: boolean;
  check_interval_minutes: number;
  alert_email: string | null;
  slack_webhook_url: string | null;
  last_status: RunStatus | null;
  last_checked_at: string | null;
  last_healthy_at: string | null;
  open_incidents_count: number;
  created_at: string;
  updated_at: string;
}

export interface StoreListResponse {
  items: StoreItem[];
  total: number;
}

export interface RunSummary {
  id: string;
  store_id: string | null;
  public_token: string;
  trigger: string;
  status: RunStatus;
  store_url: string;
  store_domain: string;
  duration_ms: number;
  checkout_hijack_detected: boolean;
  hijack_target_host?: string | null;
  duplicate_jquery_detected: boolean;
  deprecated_script_tags_count: number;
  deprecated_script_tags_files_count?: number;
  broken_scripts_count: number;
  js_errors_count: number;
  incidents_count: number;
  mobile_ssim_score: number | null;
  desktop_ssim_score: number | null;
  visual_anomaly_detected: boolean;
  started_at: string;
  finished_at: string | null;
  created_at: string;
}

export interface PlanCatalogItem {
  tier: PlanTier;
  name: string;
  price_eur_monthly: number;
  currency: string;
  tax_included: boolean;
  max_stores: number;
  check_interval_minutes: number;
  monthly_runs: number;
  video_retention_days: number;
  stripe_price_id: string;
  features: string[];
}

export interface BillingSubscriptionStatus {
  tenant_id: string;
  plan: PlanTier;
  subscription_status: string;
  max_stores: number;
  active_stores: number;
  total_stores: number;
  check_interval_minutes: number;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
}

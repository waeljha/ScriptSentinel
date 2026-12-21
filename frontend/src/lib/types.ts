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

export interface PublicTrialStatus {
  limit: number;
  used: boolean;
  remaining_audits: number;
  existing_public_token: string | null;
  existing_store_domain: string | null;
  existing_report_url: string | null;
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

export interface DiagnosticIssueItem {
  id: string;
  title: string;
  severity: IncidentSeverity;
  risk_score: number;
  urgency: string;
  impact_area: string;
  effort: string;
  simple_summary: string;
  business_impact: string;
  technical_cause: string;
  affected_items: string[];
  remediation_steps: string[];
  technical_details: string[];
}

export interface DiagnosticOverallAssessment {
  verdict: string;
  risk_score: number;
  urgency: string;
  sales_impact: string;
  issue_count: number;
}

export interface AIDiagnosisPayload {
  executive_summary: string;
  business_impact: string;
  root_cause: string;
  severity_assessment: IncidentSeverity;
  affected_apps: string[];
  remediation_steps: string[];
  script_tag_2027_action_plan: string[];
  overall_assessment?: DiagnosticOverallAssessment | null;
  issues?: DiagnosticIssueItem[];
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
  payment_failed_at?: string | null;
  grace_period_ends_at?: string | null;
  alert_email: string | null;
  slack_webhook_url: string | null;
  brand_logo_url?: string | null;
  brand_accent_color?: string | null;
  resend_enabled?: boolean;
  is_active: boolean;
  created_at: string;
}

export interface TenantCreateResponse extends TenantProfile {
  api_key: string;
}

export type UserRole = "owner" | "member" | "viewer";

export type ApiKeyScope = "full" | "ci:pr_check";

export interface UserProfile {
  id: string;
  tenant_id: string;
  email: string;
  name: string;
  role: UserRole;
  is_active: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface AuthSessionResponse {
  authenticated: boolean;
  user: UserProfile | null;
  tenant: TenantProfile;
}

export interface AuthMagicLinkResponse {
  sent: boolean;
  detail: string;
}

export interface ApiKeyItem {
  id: string;
  tenant_id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  is_active: boolean;
  last_used_at?: string | null;
  revoked_at?: string | null;
  created_at: string;
}

export interface ApiKeyCreateResponse extends ApiKeyItem {
  api_key: string;
}

export type TeamInviteRole = "member" | "viewer";

export interface TeamMemberInviteResponse {
  member: UserProfile;
  magic_link_sent: boolean;
  magic_link_preview: string | null;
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
  latest_run?: RunSummary | null;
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
  has_video_mobile?: boolean;
  has_video_desktop?: boolean;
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
  monthly_runs_used?: number;
  monthly_runs_limit?: number | null;
  video_retention_days?: number;
  payment_failed_at?: string | null;
  grace_period_ends_at?: string | null;
  in_grace_period?: boolean;
  grace_period_expired?: boolean;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
}

export interface SignedArtifactUrl {
  artifact_kind: string;
  url: string;
  expires_in: number;
}

// ---------------------------------------------------------------------------
// CSP Monitoring, Team Alert Destinations & GitHub PR Checks
// ---------------------------------------------------------------------------
export type CspTriageStatus =
  | "new"
  | "investigating"
  | "expected"
  | "resolved"
  | "ignored";

export type AlertChannelType = "slack" | "teams" | "webhook";

export interface PlatformSnippet {
  platform: string;
  title: string;
  filename: string;
  language: string;
  description: string;
  code: string;
}

export interface CspCoverageSummary {
  observed_pages_count: number;
  csp_reports_total: number;
  last_csp_report_at: string | null;
  last_synthetic_scan_status: RunStatus | null;
  last_synthetic_scan_at: string | null;
  coverage_disclaimer: string;
}

export interface CspOverview {
  store_id: string;
  store_name: string;
  domain: string;
  collector_url: string;
  grouping_rule: string;
  csp_alert_threshold: number;
  csp_alert_cooldown_minutes: number;
  total_reports_received: number;
  total_groups: number;
  open_groups: number;
  active_last_24h: number;
  coverage: CspCoverageSummary;
  snippets: PlatformSnippet[];
}

export interface CspViolationGroup {
  id: string;
  store_id: string;
  fingerprint: string;
  grouping_key: string;
  effective_directive: string;
  violated_directive: string;
  blocked_resource: string;
  blocked_host: string | null;
  disposition: "enforce" | "report" | string;
  document_host: string | null;
  sample_document_path: string | null;
  sample_source_file: string | null;
  sample_line_number: number | null;
  sample_column_number: number | null;
  sample_script_snippet: string | null;
  sample_report_format: string;
  status: CspTriageStatus;
  triage_notes: string | null;
  occurrences_count: number;
  first_seen_at: string;
  last_seen_at: string;
  last_alerted_at: string | null;
  last_alert_reason: string | null;
}

export interface CspViolationListResponse {
  items: CspViolationGroup[];
  total: number;
  directives: string[];
}

export interface CspObservedPage {
  id: string;
  normalized_url: string;
  path: string;
  source: string;
  violation_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface CspCoverageDetail {
  summary: CspCoverageSummary;
  pages: CspObservedPage[];
}

export interface AlertDestinationItem {
  id: string;
  store_id: string;
  channel: AlertChannelType;
  name: string;
  target_host: string;
  target_hint: string;
  has_signing_secret: boolean;
  is_enabled: boolean;
  min_occurrences: number;
  cooldown_minutes: number;
  last_sent_at: string | null;
  last_status: string | null;
  last_error: string | null;
  last_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface AlertDestinationTestResult {
  destination_id: string;
  channel: string;
  status: string;
  reason: string;
  http_status: number | null;
  error: string | null;
}

export interface GitHubIntegrationConfig {
  store_id: string;
  configured: boolean;
  repository: string | null;
  default_branch: string;
  monitored_paths: string[];
  has_webhook_secret: boolean;
  is_enabled: boolean;
  webhook_url: string;
  github_token_configured: boolean;
  last_pr_number: number | null;
  last_pr_status: string | null;
  last_pr_summary: string | null;
  last_checked_at: string | null;
}

export interface CspDirectiveDiffItem {
  directive: string;
  status: "added" | "removed" | "modified";
  added_sources: string[];
  removed_sources: string[];
}

export interface CspFindingItem {
  rule_id: string;
  severity: IncidentSeverity;
  directive: string;
  title: string;
  detail: string;
  recommendation: string;
}

export interface CspPrCheckResult {
  verdict: "pass" | "warn" | "fail";
  summary: string;
  base_directives_count: number;
  head_directives_count: number;
  directive_changes: CspDirectiveDiffItem[];
  findings: CspFindingItem[];
  markdown_comment: string;
}

export interface CspPatchAdditionItem {
  directive: string;
  source_to_add: string;
  violation_group_id: string;
  occurrences_count: number;
  reason: string;
}

export interface CspPatchManualActionItem {
  directive: string;
  blocked_resource: string;
  violation_group_id: string;
  occurrences_count: number;
  recommendation: string;
}

export interface CspPatchSuggestion {
  store_id: string;
  domain: string;
  observed_mode: "enforce" | "report-only" | "none";
  enforce_header: string | null;
  report_only_header: string | null;
  reporting_endpoints: string | null;
  captured_at: string | null;
  base_policy: string;
  suggested_policy: string;
  has_changes: boolean;
  active_violations_considered: number;
  already_covered_count: number;
  proposed_additions: CspPatchAdditionItem[];
  manual_actions: CspPatchManualActionItem[];
  unified_diff: string;
  analysis: CspPrCheckResult | null;
  pr_markdown: string;
}

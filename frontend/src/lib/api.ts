import type {
  AlertChannelType,
  AlertDestinationItem,
  AlertDestinationTestResult,
  ApiKeyCreateResponse,
  ApiKeyItem,
  ApiKeyScope,
  AuthMagicLinkResponse,
  AuthSessionResponse,
  BillingSubscriptionStatus,
  CspCoverageDetail,
  CspOverview,
  CspPatchSuggestion,
  CspPrCheckResult,
  CspTriageStatus,
  CspViolationGroup,
  CspViolationListResponse,
  GitHubIntegrationConfig,
  IncidentItem,
  IncidentStatus,
  PlanCatalogItem,
  PlanTier,
  PublicAuditCreateResponse,
  PublicAuditReport,
  PublicTrialStatus,
  RunSummary,
  SignedArtifactUrl,
  StoreItem,
  StoreListResponse,
  TeamInviteRole,
  TeamMemberInviteResponse,
  TenantCreateResponse,
  TenantProfile,
  UserProfile,
  UserRole,
} from "./types";
import { getStoredApiKey } from "./auth-store";
import { recordStoredDemoTrial } from "./device-fingerprint";

const DEFAULT_API_BASE = "http://127.0.0.1:8000";

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL;
  if (configured && configured.trim()) {
    return configured.trim().replace(/\/+$/, "");
  }
  // In the browser, default to same-origin relative URLs proxied via Next.js rewrites
  // so localhost, 127.0.0.1, custom ports, and LAN IPs avoid cross-origin failures.
  if (typeof window !== "undefined") {
    return "";
  }
  const internal = process.env.BACKEND_INTERNAL_URL;
  return (internal && internal.trim() ? internal.trim() : DEFAULT_API_BASE).replace(
    /\/+$/,
    ""
  );
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly reason?: string;
  readonly existingPublicToken?: string;
  readonly existingStoreDomain?: string;
  readonly existingReportUrl?: string;

  constructor(
    message: string,
    status: number,
    opts?: {
      code?: string;
      reason?: string;
      existingPublicToken?: string;
      existingStoreDomain?: string;
      existingReportUrl?: string;
    }
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = opts?.code;
    this.reason = opts?.reason;
    this.existingPublicToken = opts?.existingPublicToken;
    this.existingStoreDomain = opts?.existingStoreDomain;
    this.existingReportUrl = opts?.existingReportUrl;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit & { apiKey?: string | null } = {}
): Promise<T> {
  const { apiKey, headers, ...rest } = options;
  const mergedHeaders: Record<string, string> = {
    Accept: "application/json",
    ...(headers as Record<string, string> | undefined),
  };
  if (rest.body && !mergedHeaders["Content-Type"]) {
    mergedHeaders["Content-Type"] = "application/json";
  }
  if (apiKey) {
    mergedHeaders["X-API-Key"] = apiKey;
  }

  let response: Response;
  try {
    response = await fetch(`${getApiBaseUrl()}${path}`, {
      credentials: "include",
      ...rest,
      headers: mergedHeaders,
    });
  } catch (err) {
    throw new ApiClientError(
      "Service momentanément indisponible, réessayez dans quelques instants.",
      0,
      {
        code: "network_unreachable",
        reason: err instanceof Error ? err.message : "network_error",
      }
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }

  let body: Record<string, unknown> | null = null;
  let rawText = "";
  try {
    rawText = await response.text();
    body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : null;
  } catch {
    body = null;
  }

  if (!response.ok) {
    const code = typeof body?.error === "string" ? body.error : undefined;
    const reason = typeof body?.reason === "string" ? body.reason : undefined;
    const existingPublicToken =
      typeof body?.existing_public_token === "string"
        ? body.existing_public_token
        : undefined;
    const existingStoreDomain =
      typeof body?.existing_store_domain === "string"
        ? body.existing_store_domain
        : undefined;
    const existingReportUrl =
      typeof body?.existing_report_url === "string"
        ? body.existing_report_url
        : undefined;
    const trimmedText = rawText.trim();
    const isProxyPlain500 =
      response.status === 500 &&
      !body &&
      (trimmedText === "" || trimmedText === "Internal Server Error");
    let detail =
      response.status === 502 ||
      response.status === 503 ||
      response.status === 504 ||
      isProxyPlain500
        ? "Service momentanément indisponible, réessayez dans quelques instants."
        : `Erreur HTTP ${response.status}`;
    if (typeof body?.detail === "string") {
      detail = body.detail;
    } else if (Array.isArray(body?.detail) && body.detail.length > 0) {
      const first = body.detail[0] as Record<string, unknown>;
      detail = typeof first?.msg === "string" ? first.msg : JSON.stringify(first);
    }
    throw new ApiClientError(detail, response.status, {
      code,
      reason,
      existingPublicToken,
      existingStoreDomain,
      existingReportUrl,
    });
  }

  return body as T;
}

// ---------------------------------------------------------------------------
// Public Instant Audit & Free-Trial Status
// ---------------------------------------------------------------------------
export async function getPublicTrialStatus(
  apiKey?: string | null
): Promise<PublicTrialStatus> {
  const effectiveKey = apiKey !== undefined ? apiKey : getStoredApiKey();
  return requestJson<PublicTrialStatus>("/api/v1/public/trial-status", {
    method: "GET",
    credentials: "include",
    apiKey: effectiveKey,
  });
}

export async function createPublicAudit(
  storeUrl: string,
  wait = false
): Promise<PublicAuditCreateResponse> {
  const apiKey = getStoredApiKey();
  const created = await requestJson<PublicAuditCreateResponse>(
    "/api/v1/public/audit",
    {
      method: "POST",
      credentials: "include",
      apiKey,
      body: JSON.stringify({
        store_url: storeUrl,
        wait,
      }),
    }
  );
  if (!apiKey && created.public_token) {
    recordStoredDemoTrial({
      token: created.public_token,
      storeDomain: created.store_domain,
      reportUrl: `/audit/${encodeURIComponent(created.public_token)}`,
    });
  }
  return created;
}

export async function getPublicAuditReport(
  token: string,
  apiKey?: string | null
): Promise<PublicAuditReport> {
  return requestJson<PublicAuditReport>(
    `/api/v1/public/audit/${encodeURIComponent(token)}`,
    { apiKey }
  );
}

// ---------------------------------------------------------------------------
// Cookie-Session Auth & Scoped API Keys
// ---------------------------------------------------------------------------
export async function authRegister(payload: {
  name: string;
  email: string;
  password: string;
  plan?: PlanTier;
  alert_email?: string;
  slack_webhook_url?: string;
  turnstile_token?: string;
}): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>("/api/v1/auth/register", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function authLogin(payload: {
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function authRequestMagicLink(
  email: string
): Promise<AuthMagicLinkResponse> {
  return requestJson<AuthMagicLinkResponse>("/api/v1/auth/magic-link", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export async function authVerifyMagicLink(payload: {
  token: string;
  new_password?: string;
}): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>("/api/v1/auth/magic-link/verify", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function authLogout(): Promise<{ logged_out: boolean }> {
  return requestJson<{ logged_out: boolean }>("/api/v1/auth/logout", {
    method: "POST",
  });
}

export async function authGetMe(
  apiKey?: string | null
): Promise<AuthSessionResponse> {
  return requestJson<AuthSessionResponse>("/api/v1/auth/me", { apiKey });
}

export async function listApiKeys(
  apiKey?: string | null
): Promise<ApiKeyItem[]> {
  return requestJson<ApiKeyItem[]>("/api/v1/tenants/api-keys", { apiKey });
}

export async function createScopedApiKey(
  payload: { name: string; scopes: ApiKeyScope[] },
  apiKey?: string | null
): Promise<ApiKeyCreateResponse> {
  return requestJson<ApiKeyCreateResponse>("/api/v1/tenants/api-keys", {
    method: "POST",
    apiKey,
    body: JSON.stringify(payload),
  });
}

export async function rotatePrimaryApiKey(
  apiKey?: string | null
): Promise<ApiKeyCreateResponse> {
  return requestJson<ApiKeyCreateResponse>("/api/v1/tenants/api-keys/rotate", {
    method: "POST",
    apiKey,
  });
}

export async function revokeApiKey(
  keyId: string,
  apiKey?: string | null
): Promise<void> {
  return requestJson<void>(
    `/api/v1/tenants/api-keys/${encodeURIComponent(keyId)}`,
    { method: "DELETE", apiKey }
  );
}

// ---------------------------------------------------------------------------
// Tenants / Auth (Legacy X-API-Key compatibility)
// ---------------------------------------------------------------------------
export async function createTenant(payload: {
  name: string;
  email: string;
  plan?: PlanTier;
  alert_email?: string;
  slack_webhook_url?: string;
  turnstile_token?: string;
}): Promise<TenantCreateResponse> {
  return requestJson<TenantCreateResponse>("/api/v1/tenants", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getMyTenant(
  apiKey?: string | null
): Promise<TenantProfile> {
  return requestJson<TenantProfile>("/api/v1/tenants/me", { apiKey });
}

export async function updateTenantBranding(
  payload: {
    brand_logo_url?: string | null;
    brand_accent_color?: string | null;
  },
  apiKey?: string | null
): Promise<TenantProfile> {
  return requestJson<TenantProfile>("/api/v1/tenants/branding", {
    method: "PATCH",
    apiKey,
    body: JSON.stringify(payload),
  });
}

export async function listTeamMembers(
  apiKey?: string | null
): Promise<UserProfile[]> {
  return requestJson<UserProfile[]>("/api/v1/tenants/members", { apiKey });
}

export async function inviteTeamMember(
  payload: {
    name: string;
    email: string;
    role: TeamInviteRole;
  },
  apiKey?: string | null
): Promise<TeamMemberInviteResponse> {
  return requestJson<TeamMemberInviteResponse>(
    "/api/v1/tenants/members/invite",
    {
      method: "POST",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function updateTeamMember(
  userId: string,
  payload: { role?: UserRole; is_active?: boolean },
  apiKey?: string | null
): Promise<UserProfile> {
  return requestJson<UserProfile>(
    `/api/v1/tenants/members/${encodeURIComponent(userId)}`,
    {
      method: "PATCH",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function deactivateTeamMember(
  userId: string,
  apiKey?: string | null
): Promise<void> {
  return requestJson<void>(
    `/api/v1/tenants/members/${encodeURIComponent(userId)}`,
    {
      method: "DELETE",
      apiKey,
    }
  );
}

// ---------------------------------------------------------------------------
// Monitored Stores CRUD & Runs/Incidents
// ---------------------------------------------------------------------------
export async function listStores(
  apiKey?: string | null,
  limit = 100,
  offset = 0,
  includeLatestRun = false
): Promise<StoreListResponse> {
  const latestParam = includeLatestRun ? "&include_latest_run=true" : "";
  return requestJson<StoreListResponse>(
    `/api/v1/stores?limit=${limit}&offset=${offset}${latestParam}`,
    { apiKey }
  );
}

export async function createStore(
  apiKey: string | null | undefined,
  payload: {
    name: string;
    url: string;
    check_interval_minutes?: number;
    alert_email?: string;
    slack_webhook_url?: string;
  }
): Promise<StoreItem> {
  return requestJson<StoreItem>("/api/v1/stores", {
    method: "POST",
    apiKey,
    body: JSON.stringify(payload),
  });
}

export async function updateStore(
  apiKey: string | null | undefined,
  storeId: string,
  payload: {
    name?: string;
    url?: string;
    is_active?: boolean;
    check_interval_minutes?: number;
    alert_email?: string;
    slack_webhook_url?: string;
  }
): Promise<StoreItem> {
  return requestJson<StoreItem>(`/api/v1/stores/${encodeURIComponent(storeId)}`, {
    method: "PATCH",
    apiKey,
    body: JSON.stringify(payload),
  });
}

export async function deleteStore(
  apiKey: string | null | undefined,
  storeId: string
): Promise<void> {
  return requestJson<void>(`/api/v1/stores/${encodeURIComponent(storeId)}`, {
    method: "DELETE",
    apiKey,
  });
}

export async function triggerStoreAudit(
  apiKey: string | null | undefined,
  storeId: string,
  wait = false
): Promise<PublicAuditCreateResponse> {
  return requestJson<PublicAuditCreateResponse>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/audit`,
    {
      method: "POST",
      apiKey,
      body: JSON.stringify({ wait }),
    }
  );
}

export async function listStoreRuns(
  apiKey: string | null | undefined,
  storeId: string,
  limit = 25
): Promise<RunSummary[]> {
  return requestJson<RunSummary[]>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/runs?limit=${limit}`,
    { apiKey }
  );
}

export async function getStoreRunReport(
  apiKey: string | null | undefined,
  storeId: string,
  runId: string
): Promise<PublicAuditReport> {
  return requestJson<PublicAuditReport>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/runs/${encodeURIComponent(runId)}`,
    { apiKey }
  );
}

export async function getSignedArtifactUrl(
  apiKey: string | null | undefined,
  storeId: string,
  runId: string,
  artifactKind:
    | "video_mobile"
    | "video_desktop"
    | "screenshot_mobile"
    | "screenshot_desktop"
    | "diff_mobile"
    | "diff_desktop"
): Promise<SignedArtifactUrl> {
  return requestJson<SignedArtifactUrl>(
    `/api/v1/artifacts/stores/${encodeURIComponent(storeId)}/runs/${encodeURIComponent(
      runId
    )}/${encodeURIComponent(artifactKind)}`,
    { apiKey }
  );
}

export async function listStoreIncidents(
  apiKey: string | null | undefined,
  storeId: string,
  status?: IncidentStatus
): Promise<IncidentItem[]> {
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  return requestJson<IncidentItem[]>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/incidents${qs}`,
    { apiKey }
  );
}

export async function updateIncidentStatus(
  apiKey: string | null | undefined,
  storeId: string,
  incidentId: string,
  status: IncidentStatus
): Promise<IncidentItem> {
  return requestJson<IncidentItem>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/incidents/${encodeURIComponent(
      incidentId
    )}`,
    {
      method: "PATCH",
      apiKey,
      body: JSON.stringify({ status }),
    }
  );
}

// ---------------------------------------------------------------------------
// Stripe Billing
// ---------------------------------------------------------------------------
export async function listBillingPlans(): Promise<PlanCatalogItem[]> {
  return requestJson<PlanCatalogItem[]>("/api/v1/billing/plans");
}

export async function getSubscriptionStatus(
  apiKey?: string | null
): Promise<BillingSubscriptionStatus> {
  return requestJson<BillingSubscriptionStatus>("/api/v1/billing/subscription", {
    apiKey,
  });
}

export async function createCheckoutSession(
  apiKey: string | null | undefined,
  plan: PlanTier,
  urls?: { success_url?: string; cancel_url?: string }
): Promise<{ session_id: string; checkout_url: string; customer_id: string }> {
  return requestJson("/api/v1/billing/checkout-session", {
    method: "POST",
    apiKey,
    body: JSON.stringify({
      plan,
      success_url: urls?.success_url,
      cancel_url: urls?.cancel_url,
    }),
  });
}

export async function createPortalSession(
  apiKey: string | null | undefined,
  returnUrl?: string
): Promise<{ portal_url: string; customer_id: string }> {
  return requestJson("/api/v1/billing/portal-session", {
    method: "POST",
    apiKey,
    body: JSON.stringify({ return_url: returnUrl }),
  });
}

// ---------------------------------------------------------------------------
// CSP Collector, Violations Triage, Team Alerts & GitHub PR Checks
// ---------------------------------------------------------------------------
export async function getCspOverview(
  apiKey: string | null | undefined,
  storeId: string
): Promise<CspOverview> {
  return requestJson<CspOverview>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/overview`,
    { apiKey }
  );
}

export async function rotateCspToken(
  apiKey: string | null | undefined,
  storeId: string
): Promise<CspOverview> {
  return requestJson<CspOverview>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/rotate-token`,
    { method: "POST", apiKey }
  );
}

export async function updateCspSettings(
  apiKey: string | null | undefined,
  storeId: string,
  payload: {
    csp_alert_threshold?: number;
    csp_alert_cooldown_minutes?: number;
  }
): Promise<CspOverview> {
  return requestJson<CspOverview>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/settings`,
    {
      method: "PATCH",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function listCspViolations(
  apiKey: string | null | undefined,
  storeId: string,
  filters?: {
    status?: CspTriageStatus;
    directive?: string;
    disposition?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }
): Promise<CspViolationListResponse> {
  const params = new URLSearchParams();
  if (filters?.status) params.set("status", filters.status);
  if (filters?.directive) params.set("directive", filters.directive);
  if (filters?.disposition) params.set("disposition", filters.disposition);
  if (filters?.search) params.set("search", filters.search);
  if (filters?.limit) params.set("limit", String(filters.limit));
  if (filters?.offset) params.set("offset", String(filters.offset));
  const qs = params.toString() ? `?${params.toString()}` : "";
  return requestJson<CspViolationListResponse>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/violations${qs}`,
    { apiKey }
  );
}

export async function updateCspViolationTriage(
  apiKey: string | null | undefined,
  storeId: string,
  groupId: string,
  payload: { status?: CspTriageStatus; triage_notes?: string }
): Promise<CspViolationGroup> {
  return requestJson<CspViolationGroup>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/violations/${encodeURIComponent(groupId)}`,
    {
      method: "PATCH",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function getCspCoverage(
  apiKey: string | null | undefined,
  storeId: string
): Promise<CspCoverageDetail> {
  return requestJson<CspCoverageDetail>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/coverage`,
    { apiKey }
  );
}

export async function listAlertDestinations(
  apiKey: string | null | undefined,
  storeId: string
): Promise<AlertDestinationItem[]> {
  return requestJson<AlertDestinationItem[]>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/alert-destinations`,
    { apiKey }
  );
}

export async function createAlertDestination(
  apiKey: string | null | undefined,
  storeId: string,
  payload: {
    channel: AlertChannelType;
    name: string;
    target_url: string;
    signing_secret?: string;
    is_enabled?: boolean;
    min_occurrences?: number;
    cooldown_minutes?: number;
  }
): Promise<AlertDestinationItem> {
  return requestJson<AlertDestinationItem>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/alert-destinations`,
    {
      method: "POST",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function updateAlertDestination(
  apiKey: string | null | undefined,
  storeId: string,
  destinationId: string,
  payload: {
    name?: string;
    target_url?: string;
    signing_secret?: string;
    is_enabled?: boolean;
    min_occurrences?: number;
    cooldown_minutes?: number;
  }
): Promise<AlertDestinationItem> {
  return requestJson<AlertDestinationItem>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/alert-destinations/${encodeURIComponent(
      destinationId
    )}`,
    {
      method: "PATCH",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function deleteAlertDestination(
  apiKey: string | null | undefined,
  storeId: string,
  destinationId: string
): Promise<void> {
  return requestJson<void>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/alert-destinations/${encodeURIComponent(
      destinationId
    )}`,
    { method: "DELETE", apiKey }
  );
}

export async function testAlertDestination(
  apiKey: string | null | undefined,
  storeId: string,
  destinationId: string
): Promise<AlertDestinationTestResult> {
  return requestJson<AlertDestinationTestResult>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/alert-destinations/${encodeURIComponent(
      destinationId
    )}/test`,
    { method: "POST", apiKey }
  );
}

export async function getGitHubIntegration(
  apiKey: string | null | undefined,
  storeId: string
): Promise<GitHubIntegrationConfig> {
  return requestJson<GitHubIntegrationConfig>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/github`,
    { apiKey }
  );
}

export async function upsertGitHubIntegration(
  apiKey: string | null | undefined,
  storeId: string,
  payload: {
    repository: string;
    default_branch?: string;
    monitored_paths?: string[];
    webhook_secret?: string;
    is_enabled?: boolean;
  }
): Promise<GitHubIntegrationConfig> {
  return requestJson<GitHubIntegrationConfig>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/github`,
    {
      method: "PUT",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function runCspPrCheck(
  apiKey: string | null | undefined,
  storeId: string,
  payload: {
    base_policy?: string;
    head_policy?: string;
    diff_text?: string;
    pr_number?: number;
  }
): Promise<CspPrCheckResult> {
  return requestJson<CspPrCheckResult>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/pr-check`,
    {
      method: "POST",
      apiKey,
      body: JSON.stringify(payload),
    }
  );
}

export async function getCspPatchSuggestion(
  apiKey: string | null | undefined,
  storeId: string
): Promise<CspPatchSuggestion> {
  return requestJson<CspPatchSuggestion>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/patch-suggestion`,
    { apiKey }
  );
}

export async function fetchLiveCspPolicy(
  apiKey: string | null | undefined,
  storeId: string
): Promise<CspPatchSuggestion> {
  return requestJson<CspPatchSuggestion>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/fetch-policy`,
    { method: "POST", apiKey }
  );
}

export async function sendTestCspViolation(
  apiKey: string | null | undefined,
  storeId: string
): Promise<{
  accepted: number;
  malformed: number;
  ignored: number;
  truncated: number;
  new_groups: number;
}> {
  return requestJson(
    `/api/v1/stores/${encodeURIComponent(storeId)}/csp/test-violation`,
    { method: "POST", apiKey }
  );
}

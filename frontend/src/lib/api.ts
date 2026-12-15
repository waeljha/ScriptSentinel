import type {
  BillingSubscriptionStatus,
  IncidentItem,
  IncidentStatus,
  PlanCatalogItem,
  PlanTier,
  PublicAuditCreateResponse,
  PublicAuditReport,
  RunSummary,
  StoreItem,
  StoreListResponse,
  TenantCreateResponse,
  TenantProfile,
} from "./types";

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

  constructor(
    message: string,
    status: number,
    opts?: { code?: string; reason?: string }
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = opts?.code;
    this.reason = opts?.reason;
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
      ...rest,
      headers: mergedHeaders,
    });
  } catch (err) {
    throw new ApiClientError(
      "Impossible de joindre l'API ScriptSentinel (port 8000). Vérifiez que le serveur backend FastAPI est démarré.",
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
  try {
    body = (await response.json()) as Record<string, unknown>;
  } catch {
    body = null;
  }

  if (!response.ok) {
    const code = typeof body?.error === "string" ? body.error : undefined;
    const reason = typeof body?.reason === "string" ? body.reason : undefined;
    let detail =
      response.status === 502 || response.status === 503 || response.status === 504
        ? "L'API ScriptSentinel (port 8000) ne répond pas. Vérifiez que le serveur backend FastAPI est démarré."
        : `Erreur HTTP ${response.status}`;
    if (typeof body?.detail === "string") {
      detail = body.detail;
    } else if (Array.isArray(body?.detail) && body.detail.length > 0) {
      const first = body.detail[0] as Record<string, unknown>;
      detail = typeof first?.msg === "string" ? first.msg : JSON.stringify(first);
    }
    throw new ApiClientError(detail, response.status, { code, reason });
  }

  return body as T;
}

// ---------------------------------------------------------------------------
// Public Instant Audit
// ---------------------------------------------------------------------------
export async function createPublicAudit(
  storeUrl: string,
  wait = false
): Promise<PublicAuditCreateResponse> {
  return requestJson<PublicAuditCreateResponse>("/api/v1/public/audit", {
    method: "POST",
    body: JSON.stringify({ store_url: storeUrl, wait }),
  });
}

export async function getPublicAuditReport(
  token: string
): Promise<PublicAuditReport> {
  return requestJson<PublicAuditReport>(
    `/api/v1/public/audit/${encodeURIComponent(token)}`
  );
}

// ---------------------------------------------------------------------------
// Tenants / Auth
// ---------------------------------------------------------------------------
export async function createTenant(payload: {
  name: string;
  email: string;
  plan?: PlanTier;
  alert_email?: string;
  slack_webhook_url?: string;
}): Promise<TenantCreateResponse> {
  return requestJson<TenantCreateResponse>("/api/v1/tenants", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getMyTenant(apiKey: string): Promise<TenantProfile> {
  return requestJson<TenantProfile>("/api/v1/tenants/me", { apiKey });
}

// ---------------------------------------------------------------------------
// Monitored Stores CRUD & Runs/Incidents
// ---------------------------------------------------------------------------
export async function listStores(
  apiKey: string,
  limit = 100,
  offset = 0
): Promise<StoreListResponse> {
  return requestJson<StoreListResponse>(
    `/api/v1/stores?limit=${limit}&offset=${offset}`,
    { apiKey }
  );
}

export async function createStore(
  apiKey: string,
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
  apiKey: string,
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
  apiKey: string,
  storeId: string
): Promise<void> {
  return requestJson<void>(`/api/v1/stores/${encodeURIComponent(storeId)}`, {
    method: "DELETE",
    apiKey,
  });
}

export async function triggerStoreAudit(
  apiKey: string,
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
  apiKey: string,
  storeId: string,
  limit = 25
): Promise<RunSummary[]> {
  return requestJson<RunSummary[]>(
    `/api/v1/stores/${encodeURIComponent(storeId)}/runs?limit=${limit}`,
    { apiKey }
  );
}

export async function listStoreIncidents(
  apiKey: string,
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
  apiKey: string,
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
  apiKey: string
): Promise<BillingSubscriptionStatus> {
  return requestJson<BillingSubscriptionStatus>("/api/v1/billing/subscription", {
    apiKey,
  });
}

export async function createCheckoutSession(
  apiKey: string,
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
  apiKey: string,
  returnUrl?: string
): Promise<{ portal_url: string; customer_id: string }> {
  return requestJson("/api/v1/billing/portal-session", {
    method: "POST",
    apiKey,
    body: JSON.stringify({ return_url: returnUrl }),
  });
}

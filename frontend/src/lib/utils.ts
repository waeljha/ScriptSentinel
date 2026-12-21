import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import type {
  DeprecatedScriptTagAppItem,
  IncidentSeverity,
  PublicAuditReport,
  RunStatus,
} from "./types";

export const EMPTY_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "co.jp",
  "com.br",
  "co.nz",
  "co.za",
  "com.mx",
  "com.sg",
  "com.hk",
  "co.kr",
  "co.in",
  "com.tr",
]);

const NATIVE_SHOPIFY_EXACT = new Set([
  "cdn.shopify.com",
  "shopify.com",
  "shopifycdn.com",
  "shopifyinc.com",
  "myshopify.com",
  "shop.app",
]);

const NATIVE_SHOPIFY_SUFFIXES = [
  ".shopify.com",
  ".shopifycdn.com",
  ".shopifyinc.com",
  ".myshopify.com",
  ".shop.app",
];

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

/**
 * Normalize user input so entering "my-store.myshopify.com" becomes "https://my-store.myshopify.com".
 * Preserves explicit schemes (e.g. "http://...") so SSRF validation errors remain transparent.
 */
export function normalizeStoreUrlInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

export function formatIntervalLabel(minutes: number): string {
  if (minutes >= 60 && minutes % 60 === 0) {
    const hours = minutes / 60;
    return `Toutes les ${hours} h`;
  }
  return `Toutes les ${minutes} min`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(date);
}

export function formatDuration(ms: number): string {
  if (!ms || ms <= 0) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(Math.round(ms / 100) / 10).toFixed(1)} s`;
}

export function truncateSha256(hash: string | null | undefined): string {
  if (!hash) return "—";
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

export function formatSha256Display(
  hash: string | null | undefined,
  sizeBytes?: number | null
): { label: string; isEmptyPayload: boolean } {
  const cleaned = (hash ?? "").trim().toLowerCase();
  if (
    !cleaned ||
    cleaned === EMPTY_SHA256 ||
    (typeof sizeBytes === "number" && sizeBytes <= 0)
  ) {
    return { label: "Payload vide / bloqué", isEmptyPayload: true };
  }
  return { label: truncateSha256(cleaned), isEmptyPayload: false };
}

export function extractHostname(hostOrUrl: string): string {
  const trimmed = (hostOrUrl || "").trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.includes("://")) {
    try {
      return new URL(trimmed).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return "";
    }
  }
  return trimmed.split("/")[0].split(":")[0].replace(/\.$/, "");
}

export function isNativeShopifyDomain(hostOrUrl: string): boolean {
  const host = extractHostname(hostOrUrl);
  if (!host) return false;
  if (NATIVE_SHOPIFY_EXACT.has(host)) return true;
  return NATIVE_SHOPIFY_SUFFIXES.some(
    (suffix) => host.endsWith(suffix) && host.length > suffix.length
  );
}

export function extractRootDomain(hostOrUrl: string): string {
  const host = extractHostname(hostOrUrl);
  if (!host) return "";
  const labels = host.split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

export function sanitizeAffectedApps(apps: string[] | undefined | null): string[] {
  if (!apps || apps.length === 0) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of apps) {
    const trimmed = (raw || "").trim();
    if (!trimmed || trimmed.toLowerCase() === "unknown") continue;
    if (isNativeShopifyDomain(trimmed)) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(trimmed);
    }
  }
  return result;
}

export function resolveDeprecatedScriptTagApps(report: PublicAuditReport): {
  apps: DeprecatedScriptTagAppItem[];
  totalFiles: number;
} {
  if (
    Array.isArray(report.deprecated_script_tag_apps) &&
    report.deprecated_script_tag_apps.length > 0
  ) {
    const filtered = report.deprecated_script_tag_apps
      .filter((app) => !isNativeShopifyDomain(app.root_domain))
      .map((app) => ({
        ...app,
        sha256:
          !app.sha256 || app.sha256.trim().toLowerCase() === EMPTY_SHA256
            ? null
            : app.sha256,
      }));
    const totalFiles =
      report.deprecated_script_tags_files_count ??
      filtered.reduce((acc, a) => acc + (a.scripts_count || 1), 0);
    return { apps: filtered, totalFiles };
  }

  const eligible = (report.deprecated_script_tags || []).filter(
    (s) =>
      s.is_script_tag_2027 &&
      !isNativeShopifyDomain(s.hostname || s.url)
  );
  if (eligible.length === 0) {
    return { apps: [], totalFiles: 0 };
  }

  const appNameByRoot = new Map<string, string>();
  for (const s of eligible) {
    const root = extractRootDomain(s.hostname || s.url);
    if (root && s.app_name && !appNameByRoot.has(root)) {
      appNameByRoot.set(root, s.app_name);
    }
  }

  const grouped = new Map<string, DeprecatedScriptTagAppItem>();
  for (const s of eligible) {
    const root = extractRootDomain(s.hostname || s.url) || s.hostname;
    const resolvedAppName = s.app_name || appNameByRoot.get(root) || null;
    const groupKey = resolvedAppName ? resolvedAppName.toLowerCase() : root;
    const shaInfo = formatSha256Display(s.sha256, s.size_bytes);
    const validSha = shaInfo.isEmptyPayload ? null : s.sha256;

    const existing = grouped.get(groupKey);
    if (!existing) {
      grouped.set(groupKey, {
        group_key: groupKey,
        app_name: resolvedAppName,
        root_domain: root,
        app_category: s.app_category,
        hostnames: s.hostname ? [s.hostname] : [],
        script_urls: s.url ? [s.url] : [],
        scripts_count: 1,
        viewports: s.viewport ? [s.viewport] : [],
        sha256: validSha,
        hash_changed: Boolean(s.hash_changed),
        shop_param: s.shop_param,
        migration_hint: s.migration_hint,
      });
    } else {
      if (s.hostname && !existing.hostnames.includes(s.hostname)) {
        existing.hostnames.push(s.hostname);
      }
      if (s.url && !existing.script_urls.includes(s.url)) {
        existing.script_urls.push(s.url);
      }
      existing.scripts_count = existing.script_urls.length;
      if (s.viewport && !existing.viewports.includes(s.viewport)) {
        existing.viewports.push(s.viewport);
      }
      if (!existing.sha256 && validSha) {
        existing.sha256 = validSha;
      }
      if (s.hash_changed) {
        existing.hash_changed = true;
      }
      if (!existing.app_category && s.app_category) {
        existing.app_category = s.app_category;
      }
      if (!existing.migration_hint && s.migration_hint) {
        existing.migration_hint = s.migration_hint;
      }
    }
  }

  const apps = Array.from(grouped.values());
  const totalFiles = apps.reduce((acc, a) => acc + a.scripts_count, 0);
  return { apps, totalFiles };
}

export function statusLabel(status: RunStatus | string | null | undefined): {
  label: string;
  tone: "success" | "danger" | "warning" | "neutral" | "info";
} {
  switch (status) {
    case "healthy":
      return { label: "Sain (0 anomalie)", tone: "success" };
    case "incident_detected":
      return { label: "Incident détecté", tone: "danger" };
    case "password_protected":
      return { label: "Isolé (/password)", tone: "warning" };
    case "bot_challenge":
      return { label: "Protection anti-bot (Cloudflare)", tone: "warning" };
    case "pending":
    case "running":
      return { label: "Audit en cours…", tone: "info" };
    case "error":
      return { label: "Erreur technique", tone: "danger" };
    default:
      return { label: "Non audité", tone: "neutral" };
  }
}

export function severityLabel(severity: IncidentSeverity | string): {
  label: string;
  tone: "danger" | "warning" | "info" | "neutral";
} {
  switch (severity) {
    case "critical":
      return { label: "CRITIQUE", tone: "danger" };
    case "high":
      return { label: "ÉLEVÉE", tone: "danger" };
    case "medium":
      return { label: "MOYENNE", tone: "warning" };
    default:
      return { label: "FAIBLE", tone: "neutral" };
  }
}

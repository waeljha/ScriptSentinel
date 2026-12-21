/**
 * Minimal client-side helper remembering the link to the user's own completed free demo report.
 * Zero WebGL, Canvas, or hardware fingerprinting is performed (RGPD/ePrivacy compliant).
 */

export interface StoredDemoTrial {
  token: string;
  storeDomain: string;
  reportUrl: string;
  recordedAt: string;
}

const TRIAL_STORAGE_KEY = "scriptsentinel_demo_trial_v1";

export function getStoredDemoTrial(): StoredDemoTrial | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(TRIAL_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredDemoTrial>;
    if (!parsed?.token || !parsed?.storeDomain) return null;
    return {
      token: parsed.token,
      storeDomain: parsed.storeDomain,
      reportUrl:
        parsed.reportUrl || `/audit/${encodeURIComponent(parsed.token)}`,
      recordedAt: parsed.recordedAt || new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function recordStoredDemoTrial(entry: {
  token: string;
  storeDomain: string;
  reportUrl?: string;
}): void {
  if (typeof window === "undefined") return;
  try {
    const payload: StoredDemoTrial = {
      token: entry.token,
      storeDomain: entry.storeDomain,
      reportUrl:
        entry.reportUrl || `/audit/${encodeURIComponent(entry.token)}`,
      recordedAt: new Date().toISOString(),
    };
    window.localStorage.setItem(TRIAL_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore restricted storage environments
  }
}

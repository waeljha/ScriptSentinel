"use client";

import { useSyncExternalStore } from "react";
import type { RunStatus } from "./types";

export interface RecentAuditEntry {
  token: string;
  domain: string;
  storeUrl: string;
  status: RunStatus;
  score: number;
  updatedAt: string;
}

const STORAGE_KEY = "scriptsentinel_recent_audits";
const CHANGE_EVENT = "scriptsentinel:recent-audits";
const MAX_RECENT = 12;

let cachedRaw: string | null = null;
let cachedParsed: RecentAuditEntry[] = [];
const EMPTY_LIST: RecentAuditEntry[] = [];

function canUseStorage(): boolean {
  try {
    return (
      typeof window !== "undefined" &&
      typeof window.localStorage !== "undefined" &&
      typeof window.localStorage.getItem === "function" &&
      typeof window.localStorage.setItem === "function"
    );
  } catch {
    return false;
  }
}

export function getRecentAudits(): RecentAuditEntry[] {
  if (!canUseStorage()) return cachedParsed;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === cachedRaw) return cachedParsed;
    cachedRaw = raw;
    if (!raw) {
      cachedParsed = [];
      return cachedParsed;
    }
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      cachedParsed = parsed.filter(
        (item): item is RecentAuditEntry =>
          Boolean(item) &&
          typeof item.token === "string" &&
          typeof item.domain === "string"
      );
    } else {
      cachedParsed = [];
    }
  } catch {
    cachedParsed = [];
  }
  return cachedParsed;
}

export function recordRecentAudit(entry: RecentAuditEntry): void {
  const current = getRecentAudits();
  const deduped = [
    entry,
    ...current.filter(
      (item) => item.token !== entry.token && item.domain !== entry.domain
    ),
  ].slice(0, MAX_RECENT);

  cachedParsed = deduped;
  const serialized = JSON.stringify(deduped);
  cachedRaw = serialized;

  if (canUseStorage()) {
    try {
      window.localStorage.setItem(STORAGE_KEY, serialized);
    } catch {
      // Ignore storage quota errors
    }
  }
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }
}

function subscribe(callback: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  window.addEventListener(CHANGE_EVENT, callback);
  window.addEventListener("storage", callback);
  return () => {
    window.removeEventListener(CHANGE_EVENT, callback);
    window.removeEventListener("storage", callback);
  };
}

export function useRecentAudits(): RecentAuditEntry[] {
  return useSyncExternalStore(subscribe, getRecentAudits, () => EMPTY_LIST);
}

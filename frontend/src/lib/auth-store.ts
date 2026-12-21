"use client";

import { useEffect, useSyncExternalStore } from "react";
import type { AuthSessionResponse, TenantProfile, UserProfile } from "./types";

const LEGACY_STORAGE_KEY = "scriptsentinel_api_key";
const AUTH_CHANGE_EVENT = "scriptsentinel:auth-change";

export interface AuthSessionState {
  status: "unknown" | "loading" | "authenticated" | "unauthenticated";
  authenticated: boolean;
  user: UserProfile | null;
  tenant: TenantProfile | null;
}

const INITIAL_SESSION: AuthSessionState = {
  status: "unknown",
  authenticated: false,
  user: null,
  tenant: null,
};

let currentSession: AuthSessionState = INITIAL_SESSION;
let inMemoryApiKey: string | null = null;
let inflightCheck: Promise<AuthSessionState> | null = null;

function clearLegacyLocalStorageKey(): void {
  if (typeof window === "undefined") return;
  try {
    if (
      typeof window.localStorage !== "undefined" &&
      typeof window.localStorage.removeItem === "function"
    ) {
      window.localStorage.removeItem(LEGACY_STORAGE_KEY);
    }
  } catch {
    // Ignore restricted storage environments
  }
}

function notifyAuthListeners(): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new Event(AUTH_CHANGE_EVENT));
}

export function getAuthSessionSnapshot(): AuthSessionState {
  return currentSession;
}

export function setAuthSession(payload: AuthSessionResponse): void {
  clearLegacyLocalStorageKey();
  currentSession = {
    status: payload.authenticated ? "authenticated" : "unauthenticated",
    authenticated: payload.authenticated,
    user: payload.user ?? null,
    tenant: payload.tenant ?? null,
  };
  notifyAuthListeners();
}

export function clearAuthSession(): void {
  clearLegacyLocalStorageKey();
  inMemoryApiKey = null;
  currentSession = {
    status: "unauthenticated",
    authenticated: false,
    user: null,
    tenant: null,
  };
  notifyAuthListeners();
}

export async function refreshAuthSession(): Promise<AuthSessionState> {
  if (typeof window === "undefined") return currentSession;
  clearLegacyLocalStorageKey();
  if (inflightCheck) return inflightCheck;

  currentSession = { ...currentSession, status: "loading" };
  notifyAuthListeners();

  inflightCheck = (async () => {
    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (inMemoryApiKey) {
        headers["X-API-Key"] = inMemoryApiKey;
      }
      const res = await fetch("/api/v1/auth/me", {
        method: "GET",
        credentials: "include",
        headers,
      });
      if (!res.ok) {
        currentSession = {
          status: "unauthenticated",
          authenticated: false,
          user: null,
          tenant: null,
        };
      } else {
        const data = (await res.json()) as AuthSessionResponse;
        currentSession = {
          status: "authenticated",
          authenticated: true,
          user: data.user ?? null,
          tenant: data.tenant ?? null,
        };
      }
    } catch {
      currentSession = {
        status: "unauthenticated",
        authenticated: false,
        user: null,
        tenant: null,
      };
    } finally {
      inflightCheck = null;
      notifyAuthListeners();
    }
    return currentSession;
  })();

  return inflightCheck;
}

/**
 * In-memory-only API key accessor (never persisted to `localStorage`).
 * Used strictly for programmatic/CI testing compatibility; UI logins rely on HttpOnly cookies.
 */
export function getStoredApiKey(): string | null {
  return inMemoryApiKey;
}

export function setStoredApiKey(apiKey: string | null): void {
  clearLegacyLocalStorageKey();
  inMemoryApiKey = apiKey && apiKey.trim() ? apiKey.trim() : null;
  if (!inMemoryApiKey && currentSession.authenticated && !currentSession.user) {
    currentSession = {
      status: "unauthenticated",
      authenticated: false,
      user: null,
      tenant: null,
    };
  }
  notifyAuthListeners();
}

function subscribe(callback: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  window.addEventListener(AUTH_CHANGE_EVENT, callback);
  return () => {
    window.removeEventListener(AUTH_CHANGE_EVENT, callback);
  };
}

export function useApiKey(): string | null {
  return useSyncExternalStore(subscribe, getStoredApiKey, () => null);
}

export function useAuthSession(): AuthSessionState {
  const snapshot = useSyncExternalStore(
    subscribe,
    getAuthSessionSnapshot,
    () => INITIAL_SESSION
  );

  useEffect(() => {
    clearLegacyLocalStorageKey();
    if (snapshot.status === "unknown" && !inMemoryApiKey) {
      void refreshAuthSession();
    }
  }, [snapshot.status]);

  return snapshot;
}

"use client";

import { useSyncExternalStore } from "react";

const STORAGE_KEY = "scriptsentinel_api_key";
const CHANGE_EVENT = "scriptsentinel:apikey";

let memoryFallbackKey: string | null = null;

function hasUsableLocalStorage(): boolean {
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

export function getStoredApiKey(): string | null {
  if (typeof window === "undefined") return null;
  if (hasUsableLocalStorage()) {
    try {
      return window.localStorage.getItem(STORAGE_KEY) ?? memoryFallbackKey;
    } catch {
      return memoryFallbackKey;
    }
  }
  return memoryFallbackKey;
}

export function setStoredApiKey(apiKey: string | null): void {
  const normalized = apiKey && apiKey.trim() ? apiKey.trim() : null;
  memoryFallbackKey = normalized;
  if (typeof window === "undefined") return;
  if (hasUsableLocalStorage()) {
    try {
      if (normalized) {
        window.localStorage.setItem(STORAGE_KEY, normalized);
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Fall back to in-memory key when storage is restricted
    }
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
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

export function useApiKey(): string | null {
  return useSyncExternalStore(subscribe, getStoredApiKey, () => null);
}

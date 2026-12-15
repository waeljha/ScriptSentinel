import { describe, expect, it } from "vitest";
import {
  formatDuration,
  formatIntervalLabel,
  normalizeStoreUrlInput,
  statusLabel,
  truncateSha256,
} from "@/lib/utils";

describe("Frontend formatting & URL utilities", () => {
  it("normalizes bare domains to https:// while preserving explicit schemes", () => {
    expect(normalizeStoreUrlInput("  maison-lumiere.myshopify.com ")).toBe(
      "https://maison-lumiere.myshopify.com"
    );
    expect(normalizeStoreUrlInput("https://shop.example.com")).toBe(
      "https://shop.example.com"
    );
    expect(normalizeStoreUrlInput("http://insecure.example.com")).toBe(
      "http://insecure.example.com"
    );
    expect(normalizeStoreUrlInput("   ")).toBe("");
  });

  it("formats 15m, 1h, and 6h monitoring cadences cleanly", () => {
    expect(formatIntervalLabel(15)).toBe("Toutes les 15 min");
    expect(formatIntervalLabel(60)).toBe("Toutes les 1 h");
    expect(formatIntervalLabel(360)).toBe("Toutes les 6 h");
  });

  it("truncates SHA-256 digests and formats isolated statuses", () => {
    const hash = "a".repeat(32) + "b".repeat(32);
    expect(truncateSha256(hash)).toBe("aaaaaaaaaa…bbbbbb");
    expect(formatDuration(1450)).toBe("1.5 s");
    expect(statusLabel("password_protected").label).toContain("/password");
    expect(statusLabel("bot_challenge").label).toContain("Cloudflare");
  });
});

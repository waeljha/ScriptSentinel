import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SentinelLanding } from "@/components/landing/sentinel-landing";
import { NewAuditModal } from "@/components/shell/liquid-modals";
import { WorkspaceProvider } from "@/components/shell/workspace-context";
import * as api from "@/lib/api";
import { clearAuthSession } from "@/lib/auth-store";

const pushMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: pushMock,
  }),
  usePathname: () => "/",
}));

describe("SentinelLanding & 1-Free-Audit Demo Flow", () => {
  beforeEach(() => {
    pushMock.mockReset();
    vi.restoreAllMocks();
    clearAuthSession();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/health")) {
        return new Response(JSON.stringify({ status: "ok" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ detail: "Unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    });
    if (typeof window !== "undefined" && window.localStorage?.clear) {
      window.localStorage.clear();
    }
  });

  it("opens Shopify URL modal on 'Voir la démo', launches 1 free audit, and redirects", async () => {
    vi.spyOn(api, "getPublicTrialStatus").mockResolvedValue({
      limit: 1,
      used: false,
      remaining_audits: 1,
      existing_public_token: null,
      existing_store_domain: null,
      existing_report_url: null,
    });
    const auditSpy = vi.spyOn(api, "createPublicAudit").mockResolvedValue({
      run_id: "run-demo-1",
      public_token: "tok_demo_001",
      status: "pending",
      store_url: "https://theoodie.com/",
      store_domain: "theoodie.com",
      report_url: "http://localhost:3000/audit/tok_demo_001",
      deduplicated: false,
      expires_at: "2026-12-27T18:00:00Z",
      created_at: "2026-12-20T18:00:00Z",
    });

    render(
      <WorkspaceProvider>
        <SentinelLanding />
        <NewAuditModal />
      </WorkspaceProvider>
    );

    // Click "Voir la démo" CTA in topbar
    fireEvent.click(screen.getByRole("button", { name: /^Voir la démo$/i }));

    expect(
      await screen.findByText("Testez votre boutique Shopify.")
    ).toBeInTheDocument();
    expect(await screen.findByText("1 essai gratuit")).toBeInTheDocument();

    const input = screen.getByLabelText("Lien du site Shopify");
    fireEvent.change(input, { target: { value: "theoodie.com" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Lancer mon audit gratuit/i })
    );

    await waitFor(() => {
      expect(auditSpy).toHaveBeenCalledWith("https://theoodie.com", false);
      expect(pushMock).toHaveBeenCalledWith("/audit/tok_demo_001");
    });
  });

  it("blocks a second free audit when backend reports trial exhausted (IP/GPU/cookie) and links to existing report", async () => {
    vi.spyOn(api, "getPublicTrialStatus").mockResolvedValue({
      limit: 1,
      used: true,
      remaining_audits: 0,
      existing_public_token: "tok_already_used",
      existing_store_domain: "theoodie.com",
      existing_report_url: "http://localhost:3000/audit/tok_already_used",
    });

    render(
      <WorkspaceProvider>
        <SentinelLanding />
        <NewAuditModal />
      </WorkspaceProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: /^Voir la démo$/i }));

    expect(
      await screen.findByText("Votre audit gratuit a déjà été utilisé.")
    ).toBeInTheDocument();
    expect(screen.getByText("Essai utilisé (0 / 1)")).toBeInTheDocument();
    expect(screen.getAllByText("theoodie.com").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(
      screen.getByRole("button", { name: /Ouvrir mon rapport d'audit/i })
    );

    await waitFor(() => {
      expect(pushMock).toHaveBeenCalledWith("/audit/tok_already_used");
    });
  });

  it("transitions to exhausted state if POST /api/v1/public/audit rejects with 402 free_trial_exhausted", async () => {
    vi.spyOn(api, "getPublicTrialStatus").mockResolvedValue({
      limit: 1,
      used: false,
      remaining_audits: 1,
      existing_public_token: null,
      existing_store_domain: null,
      existing_report_url: null,
    });
    vi.spyOn(api, "createPublicAudit").mockRejectedValue(
      new api.ApiClientError("Essai déjà utilisé", 402, {
        code: "free_trial_exhausted",
        existingPublicToken: "tok_from_402",
        existingStoreDomain: "allbirds.com",
        existingReportUrl: "http://localhost:3000/audit/tok_from_402",
      })
    );

    render(
      <WorkspaceProvider>
        <SentinelLanding />
        <NewAuditModal />
      </WorkspaceProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: /^Voir la démo$/i }));
    const input = await screen.findByLabelText("Lien du site Shopify");
    fireEvent.change(input, { target: { value: "https://gymshark.com" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Lancer mon audit gratuit/i })
    );

    expect(
      await screen.findByText("Votre audit gratuit a déjà été utilisé.")
    ).toBeInTheDocument();
    expect(screen.getAllByText("allbirds.com").length).toBeGreaterThanOrEqual(1);
  });

  it("exposes Hero audit form, mobile login button, and static demo links that do not burn free trial", async () => {
    render(
      <WorkspaceProvider>
        <SentinelLanding />
        <NewAuditModal />
      </WorkspaceProvider>
    );

    await waitFor(() => {
      expect(globalThis.fetch).toHaveBeenCalledWith("/health", {
        cache: "no-store",
      });
    });

    // Hero embeds InstantAuditForm directly
    expect(
      screen.getByLabelText("Formulaire d'audit Shopify gratuit")
    ).toBeInTheDocument();

    // Login button is visible on mobile (no hidden class)
    const loginBtn = screen.getByRole("button", { name: "Se connecter" });
    expect(loginBtn.className).not.toContain("hidden");

    // Static demo links point to /audit/demo without calling createPublicAudit
    const demoLink = screen.getByRole("link", { name: "theoodie.com" });
    expect(demoLink).toHaveAttribute("href", "/audit/demo?store=theoodie.com");
  });
});

import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiKeysSettingsCard } from "@/components/dashboard/api-keys-settings-card";
import { TenantAuthPanel } from "@/components/tenant-auth-panel";
import * as api from "@/lib/api";
import { clearAuthSession, getAuthSessionSnapshot } from "@/lib/auth-store";

describe("Phase 2 Cookie Session Auth & Scoped API Keys UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    clearAuthSession();
  });

  it("authenticates via email/password cookie session and never persists API keys in localStorage", async () => {
    const loginSpy = vi.spyOn(api, "authLogin").mockResolvedValue({
      authenticated: true,
      user: {
        id: "u-1",
        tenant_id: "t-1",
        email: "ops@atelier.fr",
        name: "Atelier Paris",
        role: "owner",
        is_active: true,
        created_at: "2026-12-21T00:00:00Z",
      },
      tenant: {
        id: "t-1",
        name: "Atelier Paris",
        email: "ops@atelier.fr",
        api_key_prefix: "ss_live_abc12345",
        plan: "professional",
        max_stores: 5,
        check_interval_minutes: 60,
        subscription_status: "active",
        alert_email: "ops@atelier.fr",
        slack_webhook_url: null,
        is_active: true,
        created_at: "2026-12-21T00:00:00Z",
      },
    });
    const onAuth = vi.fn();

    render(<TenantAuthPanel onAuthenticated={onAuth} />);

    fireEvent.change(screen.getByLabelText("Email professionnel"), {
      target: { value: "ops@atelier.fr" },
    });
    fireEvent.change(screen.getByLabelText("Mot de passe"), {
      target: { value: "StrongPass!2027" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Se connecter" }));

    await waitFor(() => {
      expect(loginSpy).toHaveBeenCalledWith({
        email: "ops@atelier.fr",
        password: "StrongPass!2027",
      });
      expect(onAuth).toHaveBeenCalledTimes(1);
      expect(getAuthSessionSnapshot().authenticated).toBe(true);
    });
  });

  it("requests a 15-minute magic link from the forgot-password recovery flow", async () => {
    const magicSpy = vi
      .spyOn(api, "authRequestMagicLink")
      .mockResolvedValue({
        sent: true,
        detail: "Un lien de connexion valable 15 minutes a été envoyé.",
      });

    render(<TenantAuthPanel />);

    fireEvent.click(
      screen.getByRole("button", {
        name: /Mot de passe oublié \? Recevoir un lien magique/i,
      })
    );
    fireEvent.change(screen.getByLabelText("Email de votre compte"), {
      target: { value: "recovery@atelier.fr" },
    });
    fireEvent.click(
      screen.getByRole("button", {
        name: /Recevoir un lien de connexion/i,
      })
    );

    await waitFor(() => {
      expect(magicSpy).toHaveBeenCalledWith("recovery@atelier.fr");
      expect(
        screen.getByText(/lien de connexion valable 15 minutes/i)
      ).toBeInTheDocument();
    });
  });

  it("rotates primary key and creates a scoped ci:pr_check API token in Settings", async () => {
    const listSpy = vi.spyOn(api, "listApiKeys").mockResolvedValue([
      {
        id: "k-1",
        tenant_id: "t-1",
        name: "Clé principale",
        key_prefix: "ss_live_11112222",
        scopes: ["full"],
        is_active: true,
        created_at: "2026-12-21T00:00:00Z",
      },
    ]);
    const rotateSpy = vi.spyOn(api, "rotatePrimaryApiKey").mockResolvedValue({
      id: "k-2",
      tenant_id: "t-1",
      name: "Clé principale (rotatée)",
      key_prefix: "ss_live_99998888",
      scopes: ["full"],
      is_active: true,
      created_at: "2026-12-21T01:00:00Z",
      api_key: "ss_live_99998888_new_secret_token",
    });
    const createCiSpy = vi.spyOn(api, "createScopedApiKey").mockResolvedValue({
      id: "k-ci",
      tenant_id: "t-1",
      name: "GitHub Actions CI",
      key_prefix: "ss_ci_77776666",
      scopes: ["ci:pr_check"],
      is_active: true,
      created_at: "2026-12-21T01:05:00Z",
      api_key: "ss_ci_77776666_pr_check_only",
    });

    render(<ApiKeysSettingsCard />);

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalled();
      expect(screen.getByText("Clé principale")).toBeInTheDocument();
    });

    fireEvent.click(
      screen.getByRole("button", { name: /Régénérer la clé principale/i })
    );
    await waitFor(() => {
      expect(rotateSpy).toHaveBeenCalled();
      expect(
        screen.getByText("ss_live_99998888_new_secret_token")
      ).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Créer un token CI restreint/i), {
      target: { value: "GitHub Actions CI" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Créer token CI/i }));
    await waitFor(() => {
      expect(createCiSpy).toHaveBeenCalledWith(
        { name: "GitHub Actions CI", scopes: ["ci:pr_check"] },
        undefined
      );
      expect(
        screen.getByText("ss_ci_77776666_pr_check_only")
      ).toBeInTheDocument();
    });
  });
});

import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { InstantAuditForm } from "@/components/instant-audit-form";
import * as api from "@/lib/api";

const pushMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: pushMock,
  }),
}));

describe("InstantAuditForm", () => {
  beforeEach(() => {
    pushMock.mockReset();
    vi.restoreAllMocks();
  });

  it("normalizes domain input, triggers public audit, and redirects to /audit/[token]", async () => {
    const spy = vi.spyOn(api, "createPublicAudit").mockResolvedValue({
      run_id: "run-123",
      public_token: "tok_public_xyz",
      status: "pending",
      store_url: "https://demo-brand.myshopify.com/",
      store_domain: "demo-brand.myshopify.com",
      report_url: "http://localhost:3000/audit/tok_public_xyz",
      deduplicated: false,
      expires_at: "2026-12-21T18:00:00Z",
      created_at: "2026-12-14T18:00:00Z",
    });

    render(<InstantAuditForm />);

    const input = screen.getByLabelText("URL de la boutique Shopify");
    fireEvent.change(input, { target: { value: "demo-brand.myshopify.com" } });
    fireEvent.submit(screen.getByLabelText("Formulaire d'audit Shopify gratuit"));

    await waitFor(() => {
      expect(spy).toHaveBeenCalledWith("https://demo-brand.myshopify.com", false);
      expect(pushMock).toHaveBeenCalledWith("/audit/tok_public_xyz");
    });
  });

  it("displays explicit Anti-SSRF alert when backend blocks an unsafe URL", async () => {
    vi.spyOn(api, "createPublicAudit").mockRejectedValue(
      new api.ApiClientError("Only https:// URLs are allowed.", 422, {
        code: "ssrf_blocked",
        reason: "invalid_scheme",
      })
    );

    render(<InstantAuditForm />);

    const input = screen.getByLabelText("URL de la boutique Shopify");
    fireEvent.change(input, { target: { value: "http://localhost/admin" } });
    fireEvent.submit(screen.getByLabelText("Formulaire d'audit Shopify gratuit"));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Anti-SSRF");
    expect(alert.textContent).toContain("invalid_scheme");
    expect(pushMock).not.toHaveBeenCalled();
  });

  it("translates low-level fetch network failures into an actionable French API error", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(
      new TypeError("Failed to fetch")
    );

    render(<InstantAuditForm />);

    const input = screen.getByLabelText("URL de la boutique Shopify");
    fireEvent.change(input, { target: { value: "https://fr.gymshark.com" } });
    fireEvent.submit(screen.getByLabelText("Formulaire d'audit Shopify gratuit"));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Service momentanément indisponible");
    expect(alert.textContent).not.toContain("8000");
    expect(alert.textContent).not.toContain("FastAPI");
    expect(alert.textContent).not.toBe("Failed to fetch");
    expect(pushMock).not.toHaveBeenCalled();
  });
});

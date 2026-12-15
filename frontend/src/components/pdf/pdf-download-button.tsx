"use client";

import React, { useState } from "react";
import { FileDown } from "lucide-react";
import type { PublicAuditReport } from "@/lib/types";
import { Button } from "@/components/ui/button";

export async function generateAuditPdfBlob(
  report: PublicAuditReport,
  agencyName?: string
): Promise<Blob> {
  const [{ pdf }, { AuditPdfDocument }] = await Promise.all([
    import("@react-pdf/renderer"),
    import("./audit-pdf-document"),
  ]);
  const docElement = React.createElement(AuditPdfDocument, {
    report,
    agencyName,
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return pdf(docElement as any).toBlob();
}

export function PdfDownloadButton({
  report,
  agencyName,
  size = "md",
  variant = "outline",
  label = "Exporter PDF",
}: {
  report: PublicAuditReport;
  agencyName?: string;
  size?: "sm" | "md" | "lg";
  variant?: "primary" | "secondary" | "outline";
  label?: string;
}): React.ReactElement {
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleExport(): Promise<void> {
    setGenerating(true);
    setError(null);
    try {
      const blob = await generateAuditPdfBlob(report, agencyName);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      const safeDomain = report.store_domain.replace(/[^a-z0-9.-]/gi, "_");
      link.href = url;
      link.download = `ScriptSentinel-Audit-${safeDomain}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Échec de génération du PDF."
      );
    } finally {
      setGenerating(false);
    }
  }

  return (
    <div className="inline-flex flex-col items-end">
      <Button
        variant={variant}
        size={size}
        onClick={handleExport}
        disabled={generating}
      >
        <FileDown className="h-4 w-4" />
        <span>{generating ? "Génération PDF…" : label}</span>
      </Button>
      {error ? (
        <span className="mt-1 text-xs text-red-600">{error}</span>
      ) : null}
    </div>
  );
}

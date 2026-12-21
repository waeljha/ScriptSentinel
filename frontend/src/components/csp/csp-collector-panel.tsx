"use client";

import React, { useState } from "react";
import { Check, Copy, RefreshCw, Terminal } from "lucide-react";
import type { CspOverview, PlatformSnippet } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const PLATFORM_LABELS: Record<string, string> = {
  http: "En-têtes HTTP",
  cloudflare: "Cloudflare",
  vercel: "Vercel",
  netlify: "Netlify",
};

export function CspCollectorPanel({
  overview,
  rotating,
  onRotateToken,
}: {
  overview: CspOverview;
  rotating: boolean;
  onRotateToken: () => Promise<void>;
}): React.ReactElement {
  const deploySnippets = overview.snippets.filter(
    (s) => s.platform !== "github_actions"
  );
  const [selectedPlatform, setSelectedPlatform] = useState<string>(
    deploySnippets[0]?.platform ?? "http"
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeSnippet: PlatformSnippet | undefined =
    deploySnippets.find((s) => s.platform === selectedPlatform) ??
    deploySnippets[0];

  async function copyText(id: string, text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // Clipboard API unavailable in restricted/headless contexts
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Terminal className="h-4 w-4 text-[#83f0bd]" />
                Collecteur CSP hébergé (report-uri + report-to)
              </CardTitle>
              <CardDescription>
                URL dédiée à <strong>{overview.domain}</strong>. Le token secret
                d&apos;URL identifie le projet sans jamais faire confiance au
                corps du rapport.
              </CardDescription>
            </div>
            <Badge tone="success">Isolation par token SHA-256</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <code className="flex-1 overflow-x-auto rounded-[12px] border border-[var(--line)] bg-[#06120f]/80 px-3.5 py-2.5 font-mono text-xs text-[#b5f2db]">
              {overview.collector_url}
            </code>
            <div className="flex gap-2">
              <Button
                type="button"
                size="sm"
                variant="primary"
                onClick={() =>
                  void copyText("collector-url", overview.collector_url)
                }
              >
                {copiedId === "collector-url" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedId === "collector-url" ? "Copié" : "Copier l'URL"}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={rotating}
                onClick={() => void onRotateToken()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {rotating ? "Rotation…" : "Régénérer le token"}
              </Button>
            </div>
          </div>

          <div className="grid gap-2 rounded-[13px] border border-[var(--line)] bg-white/[0.02] p-3 text-[11px] text-[#91a29c] sm:grid-cols-3">
            <div>
              <span className="font-semibold text-[#dce8e1]">
                Formats acceptés :
              </span>{" "}
              <code>application/csp-report</code> et{" "}
              <code>application/reports+json</code>
            </div>
            <div>
              <span className="font-semibold text-[#dce8e1]">
                Protections :
              </span>{" "}
              64 Ko max, 50 rapports/lot, rate-limit par token &amp; IP
            </div>
            <div>
              <span className="font-semibold text-[#dce8e1]">
                Hygiène PII :
              </span>{" "}
              paramètres <code>?query</code>, fragments et jetons retirés avant
              stockage
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <CardTitle className="text-sm">
                Installation &amp; déploiement direct (Cloudflare, Vercel,
                Netlify)
              </CardTitle>
              <CardDescription>
                Commencez en mode <code>Content-Security-Policy-Report-Only</code>{" "}
                pour observer vos violations réelles sans bloquer vos
                utilisateurs.
              </CardDescription>
            </div>
            <div
              role="tablist"
              aria-label="Plateformes de déploiement CSP"
              className="ss-glass inline-flex flex-wrap gap-1 rounded-[11px] p-1"
            >
              {deploySnippets.map((snippet, index) => {
                const isSelected = activeSnippet?.platform === snippet.platform;
                return (
                  <button
                    key={snippet.platform}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    tabIndex={isSelected ? 0 : -1}
                    onClick={() => setSelectedPlatform(snippet.platform)}
                    onKeyDown={(e) => {
                      let nextIdx: number | null = null;
                      if (e.key === "ArrowRight") {
                        nextIdx = (index + 1) % deploySnippets.length;
                      } else if (e.key === "ArrowLeft") {
                        nextIdx =
                          (index - 1 + deploySnippets.length) %
                          deploySnippets.length;
                      } else if (e.key === "Home") {
                        nextIdx = 0;
                      } else if (e.key === "End") {
                        nextIdx = deploySnippets.length - 1;
                      }
                      if (nextIdx !== null) {
                        e.preventDefault();
                        setSelectedPlatform(deploySnippets[nextIdx].platform);
                        const buttons =
                          e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>(
                            '[role="tab"]'
                          );
                        buttons?.[nextIdx]?.focus();
                      }
                    }}
                    className={`rounded-[8px] px-2.5 py-1 text-xs font-semibold transition-all ${
                      isSelected
                        ? "bg-[#45d6a0]/20 text-[#d5ffea]"
                        : "text-[#9bb0a7] hover:text-white"
                    }`}
                  >
                    {PLATFORM_LABELS[snippet.platform] ?? snippet.platform}
                  </button>
                );
              })}
            </div>
          </div>
        </CardHeader>
        {activeSnippet ? (
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold text-[#edf0f9]">
                  {activeSnippet.title}
                </div>
                <p className="text-xs text-[#9bb0a7]">
                  {activeSnippet.description}
                </p>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  void copyText(activeSnippet.platform, activeSnippet.code)
                }
              >
                {copiedId === activeSnippet.platform ? (
                  <Check className="h-3.5 w-3.5 text-[#83f0bd]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedId === activeSnippet.platform
                  ? "Copié"
                  : `Copier (${activeSnippet.filename})`}
              </Button>
            </div>
            <pre className="overflow-x-auto rounded-[13px] border border-[var(--line)] bg-[#06120f]/85 p-4 font-mono text-[11px] leading-relaxed text-[#d4eee4]">
              <code>{activeSnippet.code}</code>
            </pre>
          </CardContent>
        ) : null}
      </Card>
    </div>
  );
}

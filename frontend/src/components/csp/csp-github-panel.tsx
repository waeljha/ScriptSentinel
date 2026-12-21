"use client";

import React, { useEffect, useState } from "react";
import { Check, Copy, GitPullRequest, Play, ShieldCheck } from "lucide-react";
import type {
  CspOverview,
  CspPrCheckResult,
  GitHubIntegrationConfig,
} from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

export function CspGitHubPanel({
  overview,
  integration,
  prefillBasePolicy,
  prefillHeadPolicy,
  onSaveIntegration,
  onRunPrCheck,
}: {
  overview: CspOverview;
  integration: GitHubIntegrationConfig | null;
  prefillBasePolicy?: string | null;
  prefillHeadPolicy?: string | null;
  onSaveIntegration: (payload: {
    repository: string;
    default_branch: string;
    monitored_paths: string[];
    webhook_secret?: string;
    is_enabled: boolean;
  }) => Promise<void>;
  onRunPrCheck: (payload: {
    base_policy?: string;
    head_policy?: string;
    diff_text?: string;
  }) => Promise<CspPrCheckResult>;
}): React.ReactElement {
  const [repository, setRepository] = useState(integration?.repository ?? "");
  const [defaultBranch, setDefaultBranch] = useState(
    integration?.default_branch ?? "main"
  );
  const [monitoredPaths, setMonitoredPaths] = useState(
    (
      integration?.monitored_paths ?? [
        "vercel.json",
        "netlify.toml",
        "public/_headers",
        "next.config.*",
        "**/*csp*",
      ]
    ).join(", ")
  );
  const [webhookSecret, setWebhookSecret] = useState("");
  const [savingConfig, setSavingConfig] = useState(false);

  const [basePolicy, setBasePolicy] = useState(
    "default-src 'self'; script-src 'self' https://cdn.example.com; object-src 'none'; base-uri 'self'; report-to csp-endpoint"
  );
  const [headPolicy, setHeadPolicy] = useState(
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; object-src 'none'; base-uri 'self'"
  );
  const [prResult, setPrResult] = useState<CspPrCheckResult | null>(null);
  const [checking, setChecking] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (integration?.repository) setRepository(integration.repository);
    if (integration?.default_branch)
      setDefaultBranch(integration.default_branch);
    if (integration?.monitored_paths?.length) {
      setMonitoredPaths(integration.monitored_paths.join(", "));
    }
  }, [integration]);

  useEffect(() => {
    if (prefillBasePolicy !== undefined && prefillBasePolicy !== null) {
      setBasePolicy(prefillBasePolicy);
    }
    if (prefillHeadPolicy !== undefined && prefillHeadPolicy !== null) {
      setHeadPolicy(prefillHeadPolicy);
    }
  }, [prefillBasePolicy, prefillHeadPolicy]);

  const ghWorkflowSnippet = overview.snippets.find(
    (s) => s.platform === "github_actions"
  );

  async function copyText(id: string, text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  async function handleSave(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setSavingConfig(true);
    try {
      await onSaveIntegration({
        repository: repository.trim(),
        default_branch: defaultBranch.trim() || "main",
        monitored_paths: monitoredPaths
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean),
        webhook_secret: webhookSecret.trim() || undefined,
        is_enabled: true,
      });
      setWebhookSecret("");
    } finally {
      setSavingConfig(false);
    }
  }

  async function handleRunCheck(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setChecking(true);
    try {
      const res = await onRunPrCheck({
        base_policy: basePolicy.trim() || undefined,
        head_policy: headPolicy.trim() || undefined,
      });
      setPrResult(res);
    } finally {
      setChecking(false);
    }
  }

  const verdictTone =
    prResult?.verdict === "fail"
      ? "danger"
      : prResult?.verdict === "warn"
        ? "warning"
        : "success";

  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <GitPullRequest className="h-4 w-4 text-[#83f0bd]" />
              Configuration GitHub PR Check
            </CardTitle>
            <CardDescription>
              Relie un dépôt <code>owner/repo</code> au contrôle automatique des
              changements CSP (via GitHub Actions ou Webhook signé HMAC).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <form onSubmit={handleSave} className="space-y-2.5">
              <Input
                aria-label="Dépôt GitHub (organisation/depot)"
                placeholder="organisation/mon-saas-web"
                value={repository}
                onChange={(e) => setRepository(e.target.value)}
                required
              />
              <div className="grid grid-cols-2 gap-2">
                <Input
                  aria-label="Branche par défaut GitHub"
                  placeholder="main"
                  value={defaultBranch}
                  onChange={(e) => setDefaultBranch(e.target.value)}
                />
                <Input
                  aria-label="Secret webhook GitHub HMAC"
                  type="password"
                  placeholder={
                    integration?.has_webhook_secret
                      ? "Secret webhook défini (remplacer…)"
                      : "Secret webhook GitHub (optionnel)"
                  }
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                />
              </div>
              <Input
                aria-label="Chemins de fichiers CSP surveillés"
                placeholder="Chemins surveillés (séparés par virgule)"
                value={monitoredPaths}
                onChange={(e) => setMonitoredPaths(e.target.value)}
              />
              <Button type="submit" disabled={savingConfig} className="w-full">
                {savingConfig
                  ? "Enregistrement…"
                  : "Enregistrer l'intégration GitHub"}
              </Button>
            </form>

            {integration ? (
              <div className="space-y-2 rounded-[13px] border border-[var(--line)] bg-white/[0.02] p-3 text-[11px] text-[#91a29c]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>URL Webhook (mode direct) :</span>
                  <button
                    type="button"
                    onClick={() =>
                      void copyText("gh-webhook", integration.webhook_url)
                    }
                    className="inline-flex items-center gap-1 font-mono text-[10px] text-[#83f0bd] hover:underline"
                  >
                    {copiedId === "gh-webhook" ? "Copié" : "Copier l'URL"}
                  </button>
                </div>
                <code className="block truncate font-mono text-[10px] text-[#c9d0df]">
                  {integration.webhook_url}
                </code>
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <Badge
                    tone={
                      integration.github_token_configured
                        ? "success"
                        : "warning"
                    }
                  >
                    {integration.github_token_configured
                      ? "GITHUB_TOKEN configuré côté serveur"
                      : "GITHUB_TOKEN absent (utilisez le workflow Actions ci-dessous)"}
                  </Badge>
                  {integration.last_pr_status ? (
                    <Badge
                      tone={
                        integration.last_pr_status === "fail"
                          ? "danger"
                          : integration.last_pr_status === "warn"
                            ? "warning"
                            : "success"
                      }
                    >
                      Dernier PR{" "}
                      {integration.last_pr_number
                        ? `#${integration.last_pr_number}`
                        : ""}
                      : {integration.last_pr_status.toUpperCase()}
                    </Badge>
                  ) : null}
                </div>
                {integration.last_checked_at ? (
                  <div className="text-[10px] text-[#7e899f]">
                    Dernière analyse :{" "}
                    {formatDateTime(integration.last_checked_at)} —{" "}
                    {integration.last_pr_summary}
                  </div>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheck className="h-4 w-4 text-[#83f0bd]" />
              Analyseur CSP de Pull Request (diff réel)
            </CardTitle>
            <CardDescription>
              Comparez la politique CSP de la branche de base et celle de votre
              PR pour vérifier les directives modifiées et détecter les
              régressions.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <form onSubmit={handleRunCheck} className="space-y-2.5">
              <div>
                <label
                  htmlFor="csp-pr-base-policy"
                  className="mb-1 block text-xs font-semibold uppercase tracking-wider text-[#9bb0a7]"
                >
                  Politique Base (production / main)
                </label>
                <textarea
                  id="csp-pr-base-policy"
                  rows={2}
                  value={basePolicy}
                  onChange={(e) => setBasePolicy(e.target.value)}
                  className="w-full rounded-[11px] border border-[var(--line)] bg-[#06120f]/80 p-2.5 font-mono text-xs text-[#e1f4ec] focus:border-[#83f0bd]/40 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="csp-pr-head-policy"
                  className="mb-1 block text-xs font-semibold uppercase tracking-wider text-[#9bb0a7]"
                >
                  Politique Head (Pull Request)
                </label>
                <textarea
                  id="csp-pr-head-policy"
                  rows={2}
                  value={headPolicy}
                  onChange={(e) => setHeadPolicy(e.target.value)}
                  className="w-full rounded-[11px] border border-[var(--line)] bg-[#06120f]/80 p-2.5 font-mono text-xs text-[#e1f4ec] focus:border-[#83f0bd]/40 focus:outline-none"
                />
              </div>
              <Button
                type="submit"
                size="sm"
                variant="primary"
                disabled={checking}
              >
                <Play className="h-3.5 w-3.5" />
                {checking ? "Analyse en cours…" : "Analyser le diff CSP"}
              </Button>
            </form>

            {prResult ? (
              <div className="space-y-2.5 rounded-[13px] border border-[var(--line)] bg-white/[0.02] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Badge tone={verdictTone}>
                      {prResult.verdict.toUpperCase()}
                    </Badge>
                    <span className="text-xs font-semibold text-[#eef5f1]">
                      {prResult.summary}
                    </span>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      void copyText("pr-md", prResult.markdown_comment)
                    }
                  >
                    {copiedId === "pr-md" ? (
                      <Check className="h-3.5 w-3.5 text-[#83f0bd]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedId === "pr-md" ? "Copié" : "Copier Markdown PR"}
                  </Button>
                </div>

                {prResult.findings.length > 0 ? (
                  <ul className="space-y-1.5 text-[11px]">
                    {prResult.findings.map((f) => (
                      <li
                        key={`${f.rule_id}-${f.directive}`}
                        className="rounded-[9px] border border-[#fb8294]/20 bg-[#c2405c]/10 px-2.5 py-2 text-[#f3d4da]"
                      >
                        <strong className="uppercase">[{f.severity}]</strong>{" "}
                        <code>{f.directive}</code> — {f.title}
                        <div className="mt-0.5 text-[10px] text-[#c9d0df]">
                          {f.recommendation}
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {ghWorkflowSnippet ? (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="text-sm">
                  {ghWorkflowSnippet.title}
                </CardTitle>
                <CardDescription>
                  {ghWorkflowSnippet.description} Ajoutez le secret{" "}
                  <code>SCRIPTSENTINEL_API_KEY</code> dans GitHub Actions.
                </CardDescription>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  void copyText("gh-workflow", ghWorkflowSnippet.code)
                }
              >
                {copiedId === "gh-workflow" ? (
                  <Check className="h-3.5 w-3.5 text-[#83f0bd]" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedId === "gh-workflow"
                  ? "Copié"
                  : `Copier (${ghWorkflowSnippet.filename})`}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <pre className="overflow-x-auto rounded-[13px] border border-[var(--line)] bg-[#06120f]/85 p-4 font-mono text-[11px] leading-relaxed text-[#d4eee4]">
              <code>{ghWorkflowSnippet.code}</code>
            </pre>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

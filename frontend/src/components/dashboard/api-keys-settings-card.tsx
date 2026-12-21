"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
} from "lucide-react";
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
import {
  createScopedApiKey,
  listApiKeys,
  revokeApiKey,
  rotatePrimaryApiKey,
} from "@/lib/api";
import type { ApiKeyCreateResponse, ApiKeyItem } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";

export function ApiKeysSettingsCard({
  apiKey,
}: {
  apiKey?: string | null;
}): React.ReactElement {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [creating, setCreating] = useState(false);
  const [ciKeyName, setCiKeyName] = useState("GitHub Actions — CSP PR Check");
  const [revealedKey, setRevealedKey] = useState<ApiKeyCreateResponse | null>(
    null
  );
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const rows = await listApiKeys(apiKey);
      setKeys(rows);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de charger vos clés API."
      );
    } finally {
      setLoading(false);
    }
  }, [apiKey]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  async function handleRotatePrimary(): Promise<void> {
    setRotating(true);
    setError(null);
    try {
      const created = await rotatePrimaryApiKey(apiKey);
      setRevealedKey(created);
      await loadKeys();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de régénérer la clé principale."
      );
    } finally {
      setRotating(false);
    }
  }

  async function handleCreateCiKey(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!ciKeyName.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const created = await createScopedApiKey(
        { name: ciKeyName.trim(), scopes: ["ci:pr_check"] },
        apiKey
      );
      setRevealedKey(created);
      setCiKeyName("");
      await loadKeys();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de créer le token CI."
      );
    } finally {
      setCreating(false);
    }
  }

  async function handleRevoke(keyId: string): Promise<void> {
    setError(null);
    try {
      await revokeApiKey(keyId, apiKey);
      await loadKeys();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Impossible de révoquer cette clé."
      );
    }
  }

  async function handleCopyRevealed(): Promise<void> {
    if (!revealedKey?.api_key) return;
    try {
      await navigator.clipboard.writeText(revealedKey.api_key);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback: user can copy manually from input
    }
  }

  return (
    <Card id="parametres-cles-api">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRound className="h-4 w-4 text-[#83f0bd]" />
            Paramètres · Clés API &amp; Token CI
          </CardTitle>
          <CardDescription>
            Votre session navigateur utilise un cookie sécurisé HttpOnly. Les
            clés API ci-dessous servent uniquement à l&apos;automatisation et à
            la CI GitHub (`ci:pr_check`).
          </CardDescription>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={rotating}
          onClick={() => void handleRotatePrimary()}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${rotating ? "animate-spin" : ""}`} />
          {rotating ? "Rotation…" : "Régénérer la clé principale"}
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {revealedKey ? (
          <div className="rounded-xl border border-[#83f0bd]/35 bg-[#123128]/50 p-4 text-xs">
            <div className="flex items-center justify-between gap-2">
              <strong className="text-[#d7ffec]">
                Nouvelle clé générée ({revealedKey.name}) — affichée une seule fois
              </strong>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void handleCopyRevealed()}
              >
                {copied ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#83f0bd]" /> Copiée
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" /> Copier
                  </>
                )}
              </Button>
            </div>
            <code className="mt-2 block break-all rounded-lg border border-[#83f0bd]/25 bg-[#060f0d] px-3 py-2 font-mono text-[11px] text-[#eef5f1]">
              {revealedKey.api_key}
            </code>
          </div>
        ) : null}

        {error ? (
          <div
            role="alert"
            className="rounded-xl border border-[#fb8294]/30 bg-[#c2405c]/15 p-3 text-xs text-[#ffd0d9]"
          >
            {error}
          </div>
        ) : null}

        {/* Create restricted CI key form */}
        <form
          onSubmit={handleCreateCiKey}
          className="flex flex-col gap-2 rounded-xl border border-white/10 bg-white/[0.02] p-3.5 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label
              htmlFor="ci-key-name"
              className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
            >
              Créer un token CI restreint (scope{" "}
              <code className="text-[#83f0bd]">ci:pr_check</code> uniquement)
            </label>
            <Input
              id="ci-key-name"
              placeholder="Ex: GitHub Actions PR Check"
              value={ciKeyName}
              onChange={(e) => setCiKeyName(e.target.value)}
              required
            />
          </div>
          <Button type="submit" size="sm" disabled={creating}>
            <Plus className="h-3.5 w-3.5" />
            {creating ? "Création…" : "Créer token CI"}
          </Button>
        </form>

        {/* Keys list */}
        <div className="space-y-2">
          {loading && keys.length === 0 ? (
            <p className="text-xs text-[#9bb0a7]">Chargement des clés API…</p>
          ) : keys.length === 0 ? (
            <p className="text-xs text-[#9bb0a7]">
              Aucune clé API enregistrée. Utilisez « Régénérer la clé principale
              » ou créez un token CI restreint.
            </p>
          ) : (
            keys.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/10 bg-white/[0.025] px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[#eef5f1]">
                      {item.name}
                    </span>
                    <code className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[11px] text-[#b8d0c5]">
                      {item.key_prefix}…
                    </code>
                    {item.scopes.map((sc) => (
                      <Badge
                        key={sc}
                        tone={sc === "ci:pr_check" ? "info" : "neutral"}
                      >
                        <Shield className="h-2.5 w-2.5" />
                        {sc}
                      </Badge>
                    ))}
                    {!item.is_active ? (
                      <Badge tone="danger">Révoquée</Badge>
                    ) : (
                      <Badge tone="success">Active</Badge>
                    )}
                  </div>
                  <div className="mt-1 text-[11px] text-[#9bb0a7]">
                    Créée le {formatDateTime(item.created_at)}
                    {item.last_used_at
                      ? ` • Dernier usage : ${formatDateTime(item.last_used_at)}`
                      : ""}
                  </div>
                </div>
                {item.is_active ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    aria-label={`Révoquer la clé ${item.name}`}
                    onClick={() => void handleRevoke(item.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-[#fb8294]" />
                    Révoquer
                  </Button>
                ) : null}
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}

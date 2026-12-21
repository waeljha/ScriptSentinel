"use client";

import React, { useEffect, useState } from "react";
import {
  AlertCircle,
  Lock,
  Monitor,
  Smartphone,
  Video,
  X,
} from "lucide-react";
import { getSignedArtifactUrl } from "@/lib/api";
import type { RunSummary } from "@/lib/types";
import { useFocusTrap } from "@/lib/use-focus-trap";
import { formatDateTime, statusLabel } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export function EvidenceVideoModal({
  apiKey,
  storeId,
  storeName,
  run,
  onClose,
}: {
  apiKey?: string | null;
  storeId: string;
  storeName: string;
  run: RunSummary;
  onClose: () => void;
}): React.ReactElement {
  const [viewport, setViewport] = useState<"mobile" | "desktop">(
    run.has_video_mobile || !run.has_video_desktop ? "mobile" : "desktop"
  );
  const [signedUrl, setSignedUrl] = useState<string | null>(null);
  const [expiresIn, setExpiresIn] = useState<number>(900);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    async function fetchSignedProof(): Promise<void> {
      setLoading(true);
      setError(null);
      setSignedUrl(null);
      try {
        const artifactKind =
          viewport === "mobile" ? "video_mobile" : "video_desktop";
        const res = await getSignedArtifactUrl(
          apiKey,
          storeId,
          run.id,
          artifactKind
        );
        if (!cancelled) {
          setSignedUrl(res.url);
          setExpiresIn(res.expires_in);
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error
              ? err.message
              : "Preuve vidéo .webm indisponible ou accès non autorisé."
          );
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }
    void fetchSignedProof();
    return () => {
      cancelled = true;
    };
  }, [apiKey, storeId, run.id, viewport]);

  const st = statusLabel(run.status);
  const dialogRef = useFocusTrap<HTMLDivElement>(true, onClose, true);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Preuve vidéo WebM — ${storeName}`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#04050a]/75 p-4 backdrop-blur-md"
    >
      <div
        ref={dialogRef}
        className="w-full max-w-3xl overflow-hidden rounded-[22px] border border-[#c3ccef]/20 bg-[#121521]/95 text-[#f2f4fb] shadow-[0_25px_90px_rgba(0,0,0,0.65)] backdrop-blur-2xl"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--line)] px-6 py-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Video className="h-4 w-4 text-[#83f0bd]" />
              <h3 className="font-display text-base font-bold text-[#f3f4fa]">
                Preuve vidéo .webm — {storeName}
              </h3>
              <Badge tone={st.tone}>{st.label}</Badge>
            </div>
            <p className="text-xs text-[#9bb0a7]">
              Run du {formatDateTime(run.started_at)} • URL signée privée (TTL{" "}
              {Math.round(expiresIn / 60)} min)
            </p>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={onClose}
            aria-label="Fermer la preuve vidéo"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>

        <div className="space-y-4 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="ss-glass inline-flex rounded-[12px] p-1">
              <button
                type="button"
                onClick={() => setViewport("mobile")}
                className={`inline-flex items-center gap-1.5 rounded-[9px] px-3 py-1 text-xs font-semibold transition-all ${
                  viewport === "mobile"
                    ? "bg-gradient-to-r from-[#9274ff]/30 to-[#5b6ffa]/20 text-[#e8e4ff]"
                    : "text-[#9bb0a7] hover:text-white"
                }`}
              >
                <Smartphone className="h-3.5 w-3.5" />
                Mobile 390×844
              </button>
              <button
                type="button"
                onClick={() => setViewport("desktop")}
                className={`inline-flex items-center gap-1.5 rounded-[9px] px-3 py-1 text-xs font-semibold transition-all ${
                  viewport === "desktop"
                    ? "bg-gradient-to-r from-[#9274ff]/30 to-[#5b6ffa]/20 text-[#e8e4ff]"
                    : "text-[#9bb0a7] hover:text-white"
                }`}
              >
                <Monitor className="h-3.5 w-3.5" />
                Desktop 1280×800
              </button>
            </div>

            <span className="inline-flex items-center gap-1.5 rounded-[9px] border border-[#56d6a8]/25 bg-[#2fa67e]/10 px-3 py-1 text-[11px] font-semibold text-[#6de0b5]">
              <Lock className="h-3 w-3" />
              Bucket R2 privé • accès vérifié
            </span>
          </div>

          {loading ? (
            <div className="flex h-64 items-center justify-center rounded-[16px] border border-[var(--line)] bg-[#060913]/80 text-xs text-[#8992aa]">
              Génération de l&apos;URL signée sécurisée…
            </div>
          ) : error ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[16px] border border-[#ebbd74]/30 bg-[#a97a2a]/12 p-4 text-xs text-[#f3c575]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <div className="font-semibold">Preuve vidéo non disponible</div>
                <p className="mt-0.5 text-[11px] opacity-85">{error}</p>
              </div>
            </div>
          ) : signedUrl ? (
            <div className="overflow-hidden rounded-[16px] border border-[var(--line)] bg-black">
              <video
                key={signedUrl}
                controls
                playsInline
                preload="metadata"
                className="max-h-[420px] w-full bg-black object-contain"
              >
                <source src={signedUrl} type="video/webm" />
                Votre navigateur ne prend pas en charge la lecture WebM.
              </video>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

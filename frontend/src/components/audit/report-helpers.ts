import type { AiReadinessResult, PublicAuditReport } from "@/lib/types";

export function computeHealthScore(
  report: PublicAuditReport,
  deprecatedAppsCount: number
): number {
  if (report.status === "error") return 0;
  if (
    report.status === "password_protected" ||
    report.status === "bot_challenge"
  ) {
    return 100;
  }

  let score = 100;
  if (report.checkout_hijack_detected) score -= 40;
  score -= Math.min(24, report.broken_scripts_count * 10);
  score -= Math.min(18, deprecatedAppsCount * 6);
  score -= Math.min(14, report.js_errors_count * 5);
  if (report.visual_anomaly_detected) score -= 12;
  if (report.duplicate_jquery_detected) score -= 5;
  return Math.max(8, Math.min(100, Math.round(score)));
}

export function healthScoreCaption(
  score: number,
  status: PublicAuditReport["status"]
): { label: string; tone: "green" | "amber" | "red" } {
  if (status === "password_protected") {
    return { label: "Isolé (/password)", tone: "amber" };
  }
  if (status === "bot_challenge") {
    return { label: "Isolé (Anti-Bot)", tone: "amber" };
  }
  if (status === "error" || score < 50) {
    return { label: "Action critique", tone: "red" };
  }
  if (score >= 85) {
    return { label: "Très bon état", tone: "green" };
  }
  if (score >= 68) {
    return { label: "Bon état · à optimiser", tone: "amber" };
  }
  return { label: "Points à corriger", tone: "red" };
}

export function computeAiReadinessScore(
  readiness: AiReadinessResult | null | undefined
): number | null {
  if (!readiness || readiness.status === "unavailable") return null;

  let points = 0;
  const bots = Object.values(readiness.robots_bots ?? {});
  const allowedBots = bots.filter((b) => b === "allowed").length;
  const unspecifiedBots = bots.filter((b) => b === "unspecified").length;
  points += Math.round(((allowedBots + unspecifiedBots * 0.5) / 4) * 40);

  const sdValues = Object.values(readiness.structured_data ?? {});
  const presentSd = sdValues.filter(Boolean).length;
  if (sdValues.length > 0) {
    points += Math.round((presentSd / sdValues.length) * 35);
  }

  if (
    readiness.llms_txt_status !== null &&
    readiness.llms_txt_status >= 200 &&
    readiness.llms_txt_status < 300
  ) {
    points += 15;
  }

  if (readiness.mobile_ttfb_ms !== null) {
    if (readiness.mobile_ttfb_ms <= 400) points += 10;
    else if (readiness.mobile_ttfb_ms <= 800) points += 6;
    else points += 2;
  }

  return Math.max(0, Math.min(100, points));
}

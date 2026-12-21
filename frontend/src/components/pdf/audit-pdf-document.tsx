import React from "react";
import {
  Document,
  Image,
  Page,
  StyleSheet,
  Text,
  View,
} from "@react-pdf/renderer";
import type { PublicAuditReport } from "@/lib/types";
import {
  formatDateTime,
  formatSha256Display,
  isNativeShopifyDomain,
  resolveDeprecatedScriptTagApps,
  statusLabel,
} from "@/lib/utils";

const styles = StyleSheet.create({
  page: {
    padding: 36,
    fontFamily: "Helvetica",
    fontSize: 10,
    color: "#0f172a",
    lineHeight: 1.4,
  },
  header: {
    borderBottomWidth: 2,
    borderBottomColor: "#0f172a",
    paddingBottom: 12,
    marginBottom: 16,
  },
  brandRow: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  brandLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  brandLogo: {
    width: 28,
    height: 28,
    objectFit: "contain",
  },
  brandTitle: {
    fontSize: 18,
    fontFamily: "Helvetica-Bold",
    color: "#0f172a",
  },
  badge: {
    fontSize: 9,
    fontFamily: "Helvetica-Bold",
    paddingVertical: 3,
    paddingHorizontal: 8,
    borderRadius: 4,
    backgroundColor: "#e2e8f0",
  },
  subtitle: {
    fontSize: 11,
    color: "#475569",
    marginTop: 4,
  },
  sectionTitle: {
    fontSize: 13,
    fontFamily: "Helvetica-Bold",
    marginTop: 14,
    marginBottom: 6,
    color: "#0f172a",
  },
  kpiGrid: {
    flexDirection: "row",
    gap: 8,
    marginVertical: 8,
  },
  kpiBox: {
    flex: 1,
    borderWidth: 1,
    borderColor: "#cbd5e1",
    borderRadius: 4,
    padding: 8,
    backgroundColor: "#f8fafc",
  },
  kpiLabel: {
    fontSize: 8,
    color: "#64748b",
    textTransform: "uppercase",
  },
  kpiValue: {
    fontSize: 12,
    fontFamily: "Helvetica-Bold",
    marginTop: 2,
  },
  cardBox: {
    borderWidth: 1,
    borderColor: "#cbd5e1",
    borderRadius: 4,
    padding: 10,
    marginBottom: 8,
    backgroundColor: "#ffffff",
  },
  dangerBox: {
    borderWidth: 1,
    borderColor: "#fecaca",
    borderRadius: 4,
    padding: 10,
    marginBottom: 8,
    backgroundColor: "#fef2f2",
  },
  bold: {
    fontFamily: "Helvetica-Bold",
  },
  muted: {
    color: "#475569",
    fontSize: 9,
  },
  tableRow: {
    flexDirection: "row",
    borderBottomWidth: 1,
    borderBottomColor: "#e2e8f0",
    paddingVertical: 5,
  },
  tableHeader: {
    flexDirection: "row",
    borderBottomWidth: 1.5,
    borderBottomColor: "#94a3b8",
    paddingVertical: 5,
    backgroundColor: "#f1f5f9",
  },
  colApp: { width: "22%", paddingHorizontal: 4 },
  colHost: { width: "28%", paddingHorizontal: 4 },
  colHash: { width: "18%", paddingHorizontal: 4 },
  colHint: { width: "32%", paddingHorizontal: 4 },
  footer: {
    marginTop: 20,
    paddingTop: 8,
    borderTopWidth: 1,
    borderTopColor: "#e2e8f0",
    fontSize: 8,
    color: "#64748b",
    flexDirection: "row",
    justifyContent: "space-between",
  },
});

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export function AuditPdfDocument({
  report,
  agencyName,
  brandLogoUrl,
  brandAccentColor,
}: {
  report: PublicAuditReport;
  agencyName?: string;
  brandLogoUrl?: string | null;
  brandAccentColor?: string | null;
}): React.ReactElement {
  const accentColor =
    brandAccentColor && HEX_COLOR_RE.test(brandAccentColor.trim())
      ? brandAccentColor.trim()
      : "#0f172a";
  const safeLogoUrl =
    brandLogoUrl && brandLogoUrl.trim().toLowerCase().startsWith("https://")
      ? brandLogoUrl.trim()
      : null;
  const statusInfo = statusLabel(report.status);
  const thirdPartyScripts = report.scripts.filter(
    (s) => s.is_third_party && !isNativeShopifyDomain(s.hostname || s.url)
  );
  const { apps: deprecatedApps } = resolveDeprecatedScriptTagApps(report);
  const deprecatedAppsCount =
    deprecatedApps.length > 0
      ? deprecatedApps.length
      : report.deprecated_script_tags_count;

  return (
    <Document
      title={`ScriptSentinel Audit - ${report.store_domain}`}
      author={agencyName || "ScriptSentinel"}
    >
      <Page size="A4" style={styles.page}>
        <View style={[styles.header, { borderBottomColor: accentColor }]}>
          <View style={styles.brandRow}>
            <View style={styles.brandLeft}>
              {safeLogoUrl ? (
                <Image src={safeLogoUrl} style={styles.brandLogo} />
              ) : null}
              <Text style={[styles.brandTitle, { color: accentColor }]}>
                ScriptSentinel{" "}
                {agencyName ? `× ${agencyName}` : "— Rapport d'Audit Shopify"}
              </Text>
            </View>
            <Text style={styles.badge}>{statusInfo.label.toUpperCase()}</Text>
          </View>
          <Text style={styles.subtitle}>
            Boutique : {report.store_domain} ({report.store_url}) • Exécuté le{" "}
            {formatDateTime(report.started_at)}
          </Text>
        </View>

        <View style={styles.kpiGrid}>
          <View style={styles.kpiBox}>
            <Text style={styles.kpiLabel}>Checkout Hijacking</Text>
            <Text style={styles.kpiValue}>
              {report.checkout_hijack_detected ? "ALERTE CRITIQUE" : "Conforme"}
            </Text>
          </View>
          <View style={styles.kpiBox}>
            <Text style={styles.kpiLabel}>Script Tags Mars 2027</Text>
            <Text style={styles.kpiValue}>{deprecatedAppsCount}</Text>
          </View>
          <View style={styles.kpiBox}>
            <Text style={styles.kpiLabel}>Anomalies / Incidents</Text>
            <Text style={styles.kpiValue}>{report.incidents_count}</Text>
          </View>
          <View style={styles.kpiBox}>
            <Text style={styles.kpiLabel}>SSIM Mobile / Desktop</Text>
            <Text style={styles.kpiValue}>
              {report.mobile_ssim_score !== null
                ? report.mobile_ssim_score.toFixed(2)
                : "—"}
              {" / "}
              {report.desktop_ssim_score !== null
                ? report.desktop_ssim_score.toFixed(2)
                : "—"}
            </Text>
          </View>
        </View>

        {report.ai_diagnosis ? (
          <View>
            <Text style={styles.sectionTitle}>
              1. Diagnostic Exécutif & Plan de Remédiation
            </Text>
            <View style={styles.cardBox}>
              {report.ai_diagnosis.overall_assessment ? (
                <Text style={[styles.bold, { marginBottom: 4 }]}>
                  Évaluation : {report.ai_diagnosis.overall_assessment.verdict} (Risque{" "}
                  {report.ai_diagnosis.overall_assessment.risk_score}/10 — Urgence :{" "}
                  {report.ai_diagnosis.overall_assessment.urgency})
                </Text>
              ) : null}
              <Text style={styles.bold}>Résumé :</Text>
              <Text>{report.ai_diagnosis.executive_summary}</Text>
              <Text style={[styles.bold, { marginTop: 6 }]}>Impact Métier :</Text>
              <Text>{report.ai_diagnosis.business_impact}</Text>
              <Text style={[styles.bold, { marginTop: 6 }]}>Cause Technique :</Text>
              <Text>{report.ai_diagnosis.root_cause}</Text>
              {report.ai_diagnosis.remediation_steps.length > 0 ? (
                <View style={{ marginTop: 6 }}>
                  <Text style={styles.bold}>Actions prioritaires :</Text>
                  {report.ai_diagnosis.remediation_steps.map((step, idx) => (
                    <Text key={idx}>
                      {idx + 1}. {step}
                    </Text>
                  ))}
                </View>
              ) : null}
            </View>
          </View>
        ) : null}

        <Text style={styles.sectionTitle}>
          2. Anomalies Confirmées ({report.incidents.length})
        </Text>
        {report.incidents.length === 0 ? (
          <View style={styles.cardBox}>
            <Text>
              Aucune anomalie fonctionnelle ou faille Checkout Hijacking détectée lors du
              parcours synthétique Mobile (390×844) et Desktop (1280×800).
            </Text>
          </View>
        ) : (
          report.incidents.map((inc) => (
            <View key={inc.id} style={styles.dangerBox}>
              <Text style={styles.bold}>
                [{inc.severity.toUpperCase()}] {inc.title}
                {inc.viewport ? ` (${inc.viewport})` : ""}
              </Text>
              <Text style={styles.muted}>{inc.description}</Text>
            </View>
          ))
        )}

        <Text style={styles.sectionTitle}>
          3. Conformité Shopify Script Tags — Échéance 1er Mars 2027 (
          {deprecatedApps.length})
        </Text>
        {deprecatedApps.length === 0 ? (
          <View style={styles.cardBox}>
            <Text>
              Aucun Script Tag tiers déprécié (?shop=...myshopify.com) détecté. La boutique est
              prête pour l&apos;échéance du 1er mars 2027.
            </Text>
          </View>
        ) : (
          <View>
            <View style={styles.tableHeader}>
              <Text style={[styles.colApp, styles.bold]}>Application</Text>
              <Text style={[styles.colHost, styles.bold]}>Domaine CDN</Text>
              <Text style={[styles.colHash, styles.bold]}>SHA-256</Text>
              <Text style={[styles.colHint, styles.bold]}>Migration 2027</Text>
            </View>
            {deprecatedApps.map((app) => (
              <View key={app.group_key} style={styles.tableRow}>
                <Text style={styles.colApp}>
                  {app.app_name || app.root_domain}
                  {app.scripts_count > 1 ? ` (${app.scripts_count})` : ""}
                </Text>
                <Text style={styles.colHost}>{app.root_domain}</Text>
                <Text style={styles.colHash}>
                  {formatSha256Display(app.sha256).label}
                </Text>
                <Text style={styles.colHint}>
                  {app.migration_hint || "Migrer vers Theme App Extension / Web Pixel."}
                </Text>
              </View>
            ))}
          </View>
        )}

        <Text style={styles.sectionTitle}>
          4. Inventaire d&apos;Intégrité SHA-256 des Scripts Tiers ({thirdPartyScripts.length})
        </Text>
        <View style={styles.cardBox}>
          {thirdPartyScripts.length === 0 ? (
            <Text>Aucun script tiers externe observé.</Text>
          ) : (
            thirdPartyScripts.slice(0, 18).map((s) => (
              <Text key={s.id} style={styles.muted}>
                • [{s.viewport}] {s.app_name ? `${s.app_name} — ` : ""}
                {s.hostname} — SHA-256: {formatSha256Display(s.sha256, s.size_bytes).label}
                {s.hash_changed ? " [MUTATION DÉTECTÉE]" : ""}
                {s.is_broken ? ` [HTTP ${s.status_code ?? "ERR"}]` : ""}
              </Text>
            ))
          )}
        </View>

        <View style={styles.footer}>
          <Text>ScriptSentinel Zero-Footprint Shopify Monitoring</Text>
          <Text>Token : {report.public_token}</Text>
        </View>
      </Page>
    </Document>
  );
}

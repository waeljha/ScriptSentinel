import type { PublicAuditReport } from "./types";

export type DemoStoreDomain = "theoodie.com" | "allbirds.com" | "gymshark.com";

export const DEMO_STORES: ReadonlyArray<{
  domain: DemoStoreDomain;
  label: string;
  tagline: string;
}> = [
  {
    domain: "theoodie.com",
    label: "theoodie.com",
    tagline: "2 Script Tags Mars 2027 détectés",
  },
  {
    domain: "allbirds.com",
    label: "allbirds.com",
    tagline: "Checkout sain · AI Readiness fort",
  },
  {
    domain: "gymshark.com",
    label: "gymshark.com",
    tagline: "Script tiers lent + audit dual-viewport",
  },
];

function buildDemoReport(
  domain: DemoStoreDomain,
  opts: {
    status: "healthy" | "incident_detected";
    durationMs: number;
    ttfbMs: number;
    deprecatedApps: Array<{
      appName: string;
      rootDomain: string;
      category: string;
      url: string;
      hint: string;
      sha256: string;
    }>;
    summary: string;
    impact: string;
    rootCause: string;
    steps: string[];
  }
): PublicAuditReport {
  const nowIso = "2026-12-20T14:30:00Z";
  const productUrl = `https://${domain}/products/bestseller`;
  const scripts = opts.deprecatedApps.map((app, idx) => ({
    id: `demo-script-${domain}-${idx}`,
    url: app.url,
    canonical_url: app.url.split("?")[0],
    hostname: new URL(app.url).hostname,
    viewport: "mobile" as const,
    status_code: 200,
    sha256: app.sha256,
    previous_sha256: null,
    hash_changed: false,
    size_bytes: 28_400 + idx * 4120,
    is_third_party: true,
    is_script_tag_2027: true,
    shop_param: `${domain.replace(".", "-")}.myshopify.com`,
    is_broken: false,
    app_name: app.appName,
    app_category: app.category,
    migration_hint: app.hint,
  }));

  const deprecatedAppsPayload = opts.deprecatedApps.map((app, idx) => ({
    group_key: `${app.rootDomain}-${idx}`,
    app_name: app.appName,
    root_domain: app.rootDomain,
    app_category: app.category,
    hostnames: [new URL(app.url).hostname],
    script_urls: [app.url],
    scripts_count: 1,
    viewports: ["mobile", "desktop"],
    sha256: app.sha256,
    hash_changed: false,
    shop_param: `${domain.replace(".", "-")}.myshopify.com`,
    migration_hint: app.hint,
  }));

  const aiReadiness = {
    status: "ok" as const,
    robots_txt_status: 200,
    robots_bots: {
      GPTBot: "allowed" as const,
      "OAI-SearchBot": "allowed" as const,
      PerplexityBot: "allowed" as const,
      "Google-Extended": "unspecified" as const,
    },
    llms_txt_status: domain === "allbirds.com" ? 200 : 404,
    llms_txt_remediation_hint:
      domain === "allbirds.com"
        ? null
        : "Ajoutez /llms.txt à la racine de votre boutique pour guider les assistants IA.",
    structured_data: {
      Product: true,
      Offer: true,
      AggregateRating: true,
      BreadcrumbList: true,
    },
    dawn_os2_structured_data: true,
    mobile_ttfb_ms: opts.ttfbMs,
  };

  return {
    run_id: `demo-run-${domain}`,
    public_token: `demo-${domain}`,
    trigger: "public_audit",
    status: opts.status,
    store_url: `https://${domain}/`,
    store_domain: domain,
    product_used_url: productUrl,
    duration_ms: opts.durationMs,
    checkout_hijack_detected: false,
    hijack_target_host: null,
    duplicate_jquery_detected: false,
    deprecated_script_tags_count: deprecatedAppsPayload.length,
    deprecated_script_tags_files_count: scripts.length,
    broken_scripts_count: 0,
    js_errors_count: 0,
    incidents_count: opts.deprecatedApps.length > 0 ? 1 : 0,
    consensus_retested: false,
    consensus_confirmed: false,
    mobile_ssim_score: 0.99,
    desktop_ssim_score: 0.99,
    visual_anomaly_detected: false,
    video_mobile_url: null,
    video_desktop_url: null,
    screenshot_mobile_url: null,
    screenshot_desktop_url: null,
    diff_mobile_url: null,
    diff_desktop_url: null,
    deprecated_script_tags: scripts,
    deprecated_script_tag_apps: deprecatedAppsPayload,
    broken_scripts: [],
    scripts,
    incidents:
      opts.deprecatedApps.length > 0
        ? [
            {
              id: `demo-inc-${domain}`,
              run_id: `demo-run-${domain}`,
              store_id: null,
              incident_type: "script_tag_2027_deprecated",
              severity: "medium",
              status: "open",
              viewport: "mobile",
              title: `${opts.deprecatedApps.length} application(s) utilisent encore l'API ScriptTag (échéance 1er mars 2027)`,
              description: opts.summary,
              evidence: {
                apps: opts.deprecatedApps.map((a) => a.appName),
              },
              ai_summary: opts.summary,
              ai_root_cause: opts.rootCause,
              ai_remediation_steps: opts.steps,
              ai_confidence: 0.96,
              ai_provider: "deterministic_fallback",
              alert_sent_at: null,
              resolved_at: null,
              created_at: nowIso,
            },
          ]
        : [],
    ai_diagnosis: {
      executive_summary: opts.summary,
      business_impact: opts.impact,
      root_cause: opts.rootCause,
      severity_assessment: opts.deprecatedApps.length > 0 ? "medium" : "low",
      affected_apps: opts.deprecatedApps.map((a) => a.appName),
      remediation_steps: opts.steps,
      script_tag_2027_action_plan: opts.deprecatedApps.map(
        (a) => `${a.appName} : ${a.hint}`
      ),
      confidence: 0.96,
      provider: "deterministic_fallback",
      used_fallback: true,
      invoked_ai: false,
    },
    ai_readiness: aiReadiness,
    report_payload: {
      viewports: [
        {
          viewport: "mobile",
          width: 390,
          height: 844,
          status: opts.status,
          final_checkout_url: `https://${domain}/checkouts/cn/demo-session`,
          checkout_hijack_detected: false,
          checkout_redirect_chain: [
            {
              url: `https://${domain}/cart`,
              hostname: domain,
              whitelisted: true,
              reason: "same_store_domain",
              status_code: 200,
            },
            {
              url: `https://${domain}/checkouts/cn/demo-session`,
              hostname: domain,
              whitelisted: true,
              reason: "same_store_domain",
              status_code: 200,
            },
          ],
          jquery_versions: ["3.7.1"],
          duplicate_jquery_detected: false,
          duration_ms: opts.durationMs,
          steps: [
            {
              step: "home",
              success: true,
              url: `https://${domain}/`,
              duration_ms: 420,
              error: null,
            },
            {
              step: "product",
              success: true,
              url: productUrl,
              duration_ms: 380,
              error: null,
            },
            {
              step: "add_to_cart",
              success: true,
              url: productUrl,
              duration_ms: 310,
              error: null,
            },
            {
              step: "checkout",
              success: true,
              url: `https://${domain}/checkouts/cn/demo-session`,
              duration_ms: 510,
              error: null,
            },
          ],
        },
      ],
    },
    partial_results: { ai_readiness: aiReadiness },
    progress_step: "complete",
    progress_percent: 100,
    error_message: null,
    expires_at: null,
    started_at: nowIso,
    finished_at: nowIso,
    created_at: nowIso,
  };
}

export const STATIC_DEMO_REPORTS: Record<DemoStoreDomain, PublicAuditReport> = {
  "theoodie.com": buildDemoReport("theoodie.com", {
    status: "incident_detected",
    durationMs: 14_200,
    ttfbMs: 248,
    deprecatedApps: [
      {
        appName: "Judge.me",
        rootDomain: "judge.me",
        category: "Avis clients",
        url: "https://cdn.judge.me/widget.js?shop=theoodie-com.myshopify.com",
        hint: "Activez le Core Snippet Theme App Extension dans Shopify Admin → Thèmes → App Embeds.",
        sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
      },
      {
        appName: "Klaviyo",
        rootDomain: "klaviyo.com",
        category: "Email & SMS Marketing",
        url: "https://static.klaviyo.com/onsite/js/klaviyo.js?shop=theoodie-com.myshopify.com",
        hint: "Migrez l'intégration Klaviyo vers l'App Embed OS 2.0 officiel avant le 1er mars 2027.",
        sha256: "1029384756abcdef1029384756abcdef1029384756abcdef1029384756abcdef",
      },
    ],
    summary:
      "Parcours checkout mobile & desktop fonctionnel sans redirection malveillante, mais 2 applications injectent encore des Script Tags legacy (?shop=) concernés par l'échéance Shopify du 1er mars 2027.",
    impact:
      "Risque de désactivation des widgets d'avis et de capture email après mars 2027 si la migration Theme App Extensions n'est pas planifiée.",
    rootCause:
      "Présence de scripts tiers chargés via l'ancienne API ScriptTag avec paramètre ?shop=.",
    steps: [
      "Activer les App Embeds OS 2.0 correspondants dans Shopify Admin → Boutique en ligne → Thèmes.",
      "Supprimer les anciens scripts ScriptTag résiduels et relancer un contrôle ScriptSentinel.",
    ],
  }),
  "allbirds.com": buildDemoReport("allbirds.com", {
    status: "healthy",
    durationMs: 11_800,
    ttfbMs: 195,
    deprecatedApps: [],
    summary:
      "Parcours acheteur dual-viewport (390×844 & 1280×800) 100 % sain : redirection checkout conforme à la liste blanche Shopify, 0 ScriptTag déprécié 2027 et données structurées complètes.",
    impact: "Aucun impact conversion détecté sur le parcours d'achat.",
    rootCause: "Boutique conforme aux standards Shopify OS 2.0.",
    steps: [
      "Activer la surveillance planifiée 24/7 pour détecter toute mutation SHA-256 ou régression visuelle SSIM.",
    ],
  }),
  "gymshark.com": buildDemoReport("gymshark.com", {
    status: "incident_detected",
    durationMs: 15_600,
    ttfbMs: 284,
    deprecatedApps: [
      {
        appName: "Yotpo",
        rootDomain: "yotpo.com",
        category: "Fidélité & Avis",
        url: "https://staticw2.yotpo.com/widget.js?shop=gymshark-com.myshopify.com",
        hint: "Passez sur le bloc Yotpo Theme App Extension afin de supprimer l'injection ScriptTag legacy.",
        sha256: "ff11ee22dd33cc44bb55aa6699778800ff11ee22dd33cc44bb55aa6699778800",
      },
    ],
    summary:
      "Parcours checkout protégé (domaine officiel vérifié), 1 ScriptTag legacy Yotpo détecté pour l'échéance Shopify du 1er mars 2027.",
    impact:
      "Widget fidélité/avis exposé à une coupure post-mars 2027 et surveillance SHA-256 recommandée sur le script tiers.",
    rootCause:
      "Chargement d'un script tiers avec paramètre ?shop= via l'API ScriptTag historique.",
    steps: [
      "Basculer Yotpo sur l'extension OS 2.0 officielle dans l'éditeur de thème Shopify.",
      "Vérifier la disparition du paramètre ?shop= lors du prochain audit.",
    ],
  }),
};

export function resolveDemoStore(raw: string | null | undefined): DemoStoreDomain {
  const cleaned = (raw || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  if (cleaned === "allbirds.com" || cleaned === "gymshark.com" || cleaned === "theoodie.com") {
    return cleaned;
  }
  return "theoodie.com";
}

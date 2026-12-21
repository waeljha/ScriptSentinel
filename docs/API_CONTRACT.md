# API Contract — ScriptSentinel (`v1`)

Mirror strictly between `backend/app/api/schemas.py` and `frontend/src/lib/types.ts`.

## Public Endpoints
- `GET /health` -> `HealthResponse` (`status`, `environment`, `database`, `timestamp`).
- `GET /api/v1/public/trial-status` -> `PublicTrialStatusResponse` (`limit`, `used`, `remaining_audits`, `existing_public_token?`, `existing_store_domain?`, `existing_report_url?`). Evaluates trusted-proxy IP and minimal technical signed `ss_trial_id` HttpOnly cookie (zero WebGL/GPU fingerprinting for RGPD/ePrivacy compliance).
- `POST /api/v1/public/audit` -> Req `PublicAuditCreateRequest` (`store_url`, `turnstile_token?`, `wait` ignored/async) -> Res `PublicAuditCreateResponse` (`run_id`, `public_token`, `status`, `store_url`, `store_domain`, `report_url`, `deduplicated`, `expires_at?`, `created_at`). Protected by 1-free-audit trial guard via Turnstile + trusted-proxy IP + minimal technical `ss_trial_id` cookie (bypassed only by active/trialing paid subscribers; Free tenants remain subject to trial guard, monthly quota, and rate limits), 15m dedup, Redis lock `SET lock:store:{id} 1 NX EX 300`.
- `GET /api/v1/public/audit/{token}` -> `PublicAuditReportResponse` (includes `deprecated_script_tag_apps`, `scripts`, `incidents`, `ai_diagnosis?`, `ai_readiness?`, `report_payload`, `partial_results` (`{ ai_readiness? }`), `progress_step`, `progress_percent`, `expires_at?`). Tenant-owned runs (`tenant_id != null`) strictly require owner `X-API-Key` (returns `404` otherwise).
- Signed artifact URL endpoints (`backend/app/api/routes/artifacts.py`, private R2 bucket, zero anonymous public bucket reads):
  - `GET /api/v1/artifacts/public/{artifact_path}` (local dev signed stream for public audits; tenant-owned runs require owner auth).
  - `GET /api/v1/artifacts/private/{artifact_path}` (local dev signed stream for `private/` and `baselines/` keys; mandatory HMAC `exp_ts` + `sig`).
  - `GET /api/v1/artifacts/stores/{store_id}/runs/{run_id}/{artifact_kind}` -> `SignedArtifactUrlResponse` (`artifact_kind`, `url`, `expires_in`). Strictly scoped to `current_tenant.id`.
- `GET /api/v1/billing/plans` -> `list[PlanCatalogItem]` (`tier`, `name`, `price_eur_monthly`, `currency`, `tax_included`, `max_stores`, `check_interval_minutes`, `monthly_runs`, `video_retention_days`, `stripe_price_id`, `features`).
- `OPTIONS|POST /api/v1/csp/collect/{ingest_token}` -> `CspCollectorIngestResponse` (`accepted`, `malformed`, `ignored`, `truncated`, `new_groups`). Token-scoped CSP collector accepting legacy `report-uri` (`application/csp-report`, `application/json`) and Reporting API `report-to` (`application/reports+json`, `application/json`). Strictly associates reports via hashed URL token (never trusts body `document-uri`), bounds body size (`64 KiB`) and batch size (`50`), enforces per-token/per-IP rate limits, collapses dynamic IDs/UUIDs (`collapse_ids=True`) and strips query strings/fragments/userinfo on `documentURL` (`CspObservedPage`), dispatches team alerts asynchronously via `BackgroundTasks` / TaskIQ, and handles malformed payloads without HTTP 500.
- `POST /api/v1/integrations/github/webhook` -> Per-integration HMAC-SHA256 (`X-Hub-Signature-256`, no global secret fallback) verified GitHub `pull_request` webhook receiver (filtered by `LOWER(repository)` in SQL) that evaluates CSP header diffs and posts PR comments when `GITHUB_TOKEN` is configured.

## Authenticated Endpoints (strict `tenant_id` scoping via `HttpOnly` `ss_session` cookie OR `X-API-Key`)
- **Cookie-Session Auth & Recovery (`/api/v1/auth`)**:
  - `POST /api/v1/auth/register` -> `AuthRegisterRequest` (`name`, `email`, `password`, `plan?`, `alert_email?`, `slack_webhook_url?`, `turnstile_token?`) -> `AuthSessionResponse` (`authenticated`, `user`, `tenant`). Creates Tenant + owner User + initial `full` API key, sets `HttpOnly; SameSite=Lax` (`Secure` in HTTPS/prod) `ss_session` cookie, encrypts `slack_webhook_url` at rest (`v2:` AES-256-GCM).
  - `POST /api/v1/auth/login` -> `AuthLoginRequest` (`email`, `password`) -> `AuthSessionResponse` (rate-limited per IP, PBKDF2-HMAC-SHA256 verification, sets `HttpOnly` `ss_session` cookie).
  - `POST /api/v1/auth/magic-link` -> `AuthMagicLinkRequest` (`email`) -> `AuthMagicLinkResponse` (`sent`, `detail`). Sends single-use 15-minute link via Resend (or logs URL in dev when `RESEND_API_KEY` is absent); auto-provisions owner User for legacy tenants; neutral response prevents email enumeration.
  - `POST /api/v1/auth/magic-link/verify` -> `AuthMagicLinkVerifyRequest` (`token`, `new_password?`) -> `AuthSessionResponse` (consumes single-use token, optionally resets password, sets `HttpOnly` `ss_session` cookie).
  - `POST /api/v1/auth/logout` -> `AuthLogoutResponse` (`logged_out`). Revokes active DB session and clears `ss_session` cookie.
  - `GET /api/v1/auth/me` -> `AuthSessionResponse` (verifies active cookie session or `X-API-Key`).
- **Tenants & Scoped API Keys (`/api/v1/tenants`)**:
  - `POST /api/v1/tenants` -> `TenantCreateRequest` (`name`, `email`, `plan?`, `alert_email?`, `slack_webhook_url?`, `turnstile_token?`) -> `TenantCreateResponse` (protected by per-IP rate-limit + Cloudflare Turnstile when configured; neutral conflict message preventing email enumeration; always provisions on `free` tier with `20` runs/mo cap; encrypts `slack_webhook_url` at rest and masks on read; returns `api_key` once and `resend_enabled`).
  - `GET /api/v1/tenants/me` -> `TenantResponse` (includes `payment_failed_at?`, `grace_period_ends_at?`, `brand_logo_url?`, `brand_accent_color?`, `resend_enabled`, masked `slack_webhook_url?`).
  - `PATCH /api/v1/tenants/branding` -> `TenantBrandingUpdateRequest` (`brand_logo_url?` SSRF-validated HTTPS only, `brand_accent_color?` `#rrggbb`) -> `TenantResponse` (owner-only when cookie-authenticated).
  - `GET /api/v1/tenants/members` -> `list[UserProfileResponse]` (`id`, `tenant_id`, `email`, `name`, `role`: `owner | member | viewer`, `is_active`, `last_login_at?`, `created_at`).
  - `POST /api/v1/tenants/members/invite` -> `TeamMemberInviteRequest` (`name`, `email`, `role`: `member | viewer`) -> `TeamMemberInviteResponse` (`member`, `magic_link_sent`, `magic_link_preview?` in dev without Resend; owner-only).
  - `PATCH /api/v1/tenants/members/{user_id}` -> `TeamMemberUpdateRequest` (`role?`, `is_active?`) -> `UserProfileResponse` (owner-only; protects last active owner).
  - `DELETE /api/v1/tenants/members/{user_id}` -> `204 No Content` (deactivates member and revokes active `user_sessions`; owner-only; protects self & last active owner).
  - `GET /api/v1/tenants/api-keys` -> `list[ApiKeyResponse]` (`id`, `tenant_id`, `name`, `key_prefix`, `scopes`, `is_active`, `last_used_at?`, `revoked_at?`, `created_at`).
  - `POST /api/v1/tenants/api-keys` -> `ApiKeyCreateRequest` (`name`, `scopes`: `full | ci:pr_check`) -> `ApiKeyCreateResponse` (returns plaintext `api_key` once; `ci:pr_check` keys are strictly restricted to `POST /api/v1/stores/{store_id}/csp/pr-check` and receive `403` elsewhere).
  - `POST /api/v1/tenants/api-keys/rotate` -> `ApiKeyCreateResponse` (revokes active `full` keys, updates primary tenant key without disrupting `ci:pr_check` keys).
  - `DELETE /api/v1/tenants/api-keys/{key_id}` -> `204 No Content` (revokes key immediately).
- `/api/v1/stores` CRUD (`StoreCreateRequest`, `StoreUpdateRequest`, `StoreResponse` with optional `latest_run?: RunSummaryResponse`, `StoreListResponse`; `GET /api/v1/stores?include_latest_run=true` loads latest run per store via single SQL window function eliminating N+1), manual audit trigger (`POST /{store_id}/audit` with `StoreAuditTriggerRequest`; rejects `wait=true` with `400` in production; enforces 7-day grace expiry -> `402` and monthly run quota -> `429`), runs (`GET /{store_id}/runs` -> `list[RunSummaryResponse]` including `has_video_mobile`/`has_video_desktop`, `GET /{store_id}/runs/{run_id}` -> `PublicAuditReportResponse`), incidents (`GET /{store_id}/incidents`, `PATCH /{store_id}/incidents/{incident_id}` with `IncidentStatusUpdateRequest`).
- `/api/v1/stores/{store_id}/csp`:
  - `GET /overview` -> `CspOverviewResponse` (hosted collector URL, grouping rule explanation, alert threshold/cooldown, KPIs, honest coverage summary, and copy-ready snippets for HTTP, Cloudflare, Vercel, Netlify, GitHub Actions).
  - `POST /rotate-token` -> `CspOverviewResponse` (rotates collector secret token, invalidating the prior URL immediately).
  - `POST /test-violation` -> `CspCollectorIngestResponse` (injects a synthetic test CSP violation for 1-click guided onboarding verification).
  - `PATCH /settings` -> `CspSettingsUpdateRequest` -> `CspOverviewResponse` (`csp_alert_threshold`, `csp_alert_cooldown_minutes`).
  - `GET /violations` -> `CspViolationListResponse` (filterable by `status`, `directive`, `disposition`, `search`, `limit`, `offset`; returns grouped violations and available directive facets).
  - `PATCH /violations/{group_id}` -> `CspViolationTriageUpdateRequest` -> `CspViolationGroupResponse` (updates triage `status` and `triage_notes`).
  - `GET /coverage` -> `CspCoverageDetailResponse` (distinct observed pages from CSP reports + synthetic scans + latest synthetic scan status + explicit non-exhaustive coverage disclaimer).
  - `GET /patch-suggestion` -> `CspPatchSuggestionResponse` (cross-references latest observed production CSP headers with active `new`/`investigating` violation groups, proposes minimal origin-only additions, separates unsafe inline/eval/http manual actions, and builds a unified diff + PR Markdown).
  - `POST /fetch-policy` -> `CspPatchSuggestionResponse` (performs SSRF-guarded HTTPS GET on `store.url` to capture fresh production `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, and `Reporting-Endpoints` headers with nonces redacted, persists them, and returns updated patch suggestions).
  - `POST /pr-check` -> `CspPrCheckRequest` (`base_policy`, `head_policy`, `diff_text`, `pr_number?`) -> `CspPrCheckResponse` (`verdict`: `pass|warn|fail`, `summary`, `directive_changes`, `findings`, `markdown_comment`).
- `/api/v1/stores/{store_id}/alert-destinations`:
  - `GET`, `POST` (`AlertDestinationCreateRequest`), `PATCH /{destination_id}` (`AlertDestinationUpdateRequest`), `DELETE /{destination_id}` -> `AlertDestinationResponse` (`slack | teams | webhook`, SSRF-validated, URLs & signing secrets encrypted at rest and masked on read, per-destination `min_occurrences` and `cooldown_minutes`, `last_reason`).
  - `POST /{destination_id}/test` -> `AlertDestinationTestResponse` (live test dispatch verifying connectivity & HMAC signing).
- `/api/v1/stores/{store_id}/github`:
  - `GET`, `PUT` (`GitHubIntegrationUpsertRequest`) -> `GitHubIntegrationResponse` (`repository`, `default_branch`, `monitored_paths`, `has_webhook_secret`, `webhook_url`, `github_token_configured`, last PR check status/summary).
- `/api/v1/billing`:
  - `GET /api/v1/billing/subscription` -> `BillingSubscriptionStatusResponse` (includes `monthly_runs_used`, `monthly_runs_limit`, `video_retention_days`, `payment_failed_at?`, `grace_period_ends_at?`, `in_grace_period`, `grace_period_expired`).
  - `POST /api/v1/billing/checkout-session` (`BillingCheckoutRequest` -> `BillingCheckoutResponse`).
  - `POST /api/v1/billing/portal-session` (`BillingPortalRequest` -> `BillingPortalResponse`).
  - `POST /api/v1/billing/webhook` (HMAC `Stripe-Signature`, DB-idempotent via `stripe_webhook_events`, 7-day grace on `invoice.payment_failed`, Resend welcome email on first `checkout.session.completed` -> `BillingWebhookResponse` with `duplicate`).

## Shared Enums & Value Types
- `PlanTier`: `free | starter | professional | agency`
- `PlanCatalog` (EUR HT, single dual-viewport journey): Free (`1` store, `6h`, `20` runs/mo, `7d` video) | Starter `39 €` (`1` store, `6h`, `150` runs/mo, `14d` video) | Professional `89 €` (`5` stores, `1h`, `4 000` runs/mo, `30d` video) | Agency `229 €` (`10` stores, `1h` default / `15m` priority, `10 000` runs/mo, `90d` video).
- `RunStatus`: `pending | running | healthy | incident_detected | password_protected | bot_challenge | error`
- `AuditProgressStep`: `queued | product_discovery | mobile_scan | desktop_scan | analysis | complete | failed`
- `AiReadinessResult`: `{ status, robots_txt_status, robots_bots, llms_txt_status, llms_txt_remediation_hint, structured_data, dawn_os2_structured_data, mobile_ttfb_ms, error? }` (source of truth: `backend/app/scanner/ai_readiness.py`)
- `AIDiagnosisPayload`: `{ executive_summary, business_impact, root_cause, severity_assessment, affected_apps, remediation_steps, script_tag_2027_action_plan, overall_assessment?: { verdict, risk_score, urgency, sales_impact, issue_count }, issues?: [{ id, title, severity, risk_score, urgency, impact_area, effort, simple_summary, business_impact, technical_cause, affected_items, remediation_steps, technical_details }], confidence, provider, used_fallback, invoked_ai }` (French-first, source of truth: `backend/app/services/ai_diagnostics.py`)
- `IncidentSeverity`: `critical | high | medium | low`
- `IncidentStatus`: `open | acknowledged | resolved`
- `CspTriageStatus`: `new | investigating | expected | resolved | ignored`
- `AlertChannelType`: `slack | teams | webhook`

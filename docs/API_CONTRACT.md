# API Contract — ScriptSentinel (`v1`)

Mirror strictly between `backend/app/api/schemas.py` and `frontend/src/lib/types.ts`.

## Public Endpoints
- `GET /health` -> `HealthResponse` (`status`, `environment`, `database`, `timestamp`).
- `POST /api/v1/public/audit` -> Req `PublicAuditCreateRequest` (`store_url`, `turnstile_token?`, `wait` ignored/async) -> Res `PublicAuditCreateResponse` (`run_id`, `public_token`, `status`, `store_url`, `store_domain`, `report_url`, `deduplicated`, `expires_at?`, `created_at`). Protected by rate-limit, 15m dedup, Turnstile, Redis lock.
- `GET /api/v1/public/audit/{token}` -> `PublicAuditReportResponse` (includes `deprecated_script_tag_apps`, `scripts`, `incidents`, `ai_diagnosis?`, `ai_readiness?`, `report_payload`, `partial_results` (`{ ai_readiness? }`), `progress_step` (`queued | product_discovery | mobile_scan | desktop_scan | analysis | complete | failed`), `progress_percent`, `expires_at?`).
- Signed artifact URL endpoints (`backend/app/api/routes/artifacts.py`):
  - `GET /api/v1/artifacts/public/{artifact_path}` (local storage dev/signed stream).
  - `GET /api/v1/artifacts/stores/{store_id}/runs/{run_id}/{artifact_kind}` -> `SignedArtifactUrlResponse` (`artifact_kind`, `url`, `expires_in`).
- `GET /api/v1/billing/plans` -> `list[PlanCatalogItem]` (`tier`, `name`, `price_eur_monthly`, `currency`, `tax_included`, `max_stores`, `check_interval_minutes`, `monthly_runs`, `video_retention_days`, `stripe_price_id`, `features`).

## Authenticated Endpoints (strict `tenant_id` scoping via `X-API-Key`)
- `POST /api/v1/tenants` -> `TenantCreateRequest` -> `TenantCreateResponse` (returns `api_key` once).
- `GET /api/v1/tenants/me` -> `TenantResponse`.
- `/api/v1/stores` CRUD (`StoreCreateRequest`, `StoreUpdateRequest`, `StoreResponse`, `StoreListResponse`), manual audit trigger (`POST /{store_id}/audit` with `StoreAuditTriggerRequest`), runs (`GET /{store_id}/runs` -> `list[RunSummaryResponse]`, `GET /{store_id}/runs/{run_id}` -> `PublicAuditReportResponse`), incidents (`GET /{store_id}/incidents`, `PATCH /{store_id}/incidents/{incident_id}` with `IncidentStatusUpdateRequest`).
- `/api/v1/billing`:
  - `GET /api/v1/billing/subscription` -> `BillingSubscriptionStatusResponse`.
  - `POST /api/v1/billing/checkout-session` (`BillingCheckoutRequest` -> `BillingCheckoutResponse`).
  - `POST /api/v1/billing/portal-session` (`BillingPortalRequest` -> `BillingPortalResponse`).
  - `POST /api/v1/billing/webhook` (HMAC `Stripe-Signature` -> `BillingWebhookResponse`).

## Shared Enums & Value Types
- `PlanTier`: `free | starter | professional | agency`
- `PlanCatalog` (EUR HT, single dual-viewport journey): Starter `39 €` (`1` store, `6h`, `150` runs/mo, `14d` video) | Professional `89 €` (`5` stores, `1h`, `4 000` runs/mo, `30d` video) | Agency `229 €` (`25` stores, `15m`, `75 000` runs/mo, `90d` video).
- `RunStatus`: `pending | running | healthy | incident_detected | password_protected | bot_challenge | error`
- `AuditProgressStep`: `queued | product_discovery | mobile_scan | desktop_scan | analysis | complete | failed`
- `AiReadinessResult`: `{ status, robots_txt_status, robots_bots, llms_txt_status, llms_txt_remediation_hint, structured_data, dawn_os2_structured_data, mobile_ttfb_ms, error? }` (source of truth: `backend/app/scanner/ai_readiness.py`)
- `IncidentSeverity`: `critical | high | medium | low`
- `IncidentStatus`: `open | acknowledged | resolved`

# API Contract — ScriptSentinel (`v1`)

Mirror strictly between `backend/app/api/schemas.py` and `frontend/src/lib/types.ts`.

## Public Endpoints
- `GET /health` -> `HealthResponse` (`status`, `environment`, `database`, `timestamp`).
- `POST /api/v1/public/audit` -> Req `PublicAuditCreateRequest` (`store_url`, `turnstile_token?`, `wait` ignored/async) -> Res `PublicAuditCreateResponse` (`run_id`, `public_token`, `status`, `store_url`, `store_domain`, `report_url`, `deduplicated`, `expires_at?`, `created_at`). Protected by rate-limit, 15m dedup, Turnstile, Redis `SET lock:store:{id} 1 NX EX 300`.
- `GET /api/v1/public/audit/{token}` -> `PublicAuditReportResponse` (includes `deprecated_script_tag_apps`, `scripts`, `incidents`, `ai_diagnosis?`, `report_payload`, `partial_results`, `progress_step`, `progress_percent`, `expires_at?`).
- Signed artifact URL endpoint (`backend/app/api/routes/artifacts.py`) -> `SignedArtifactUrlResponse` (`artifact_kind`, `url`, `expires_in`).

## Authenticated Endpoints (strict `tenant_id` scoping)
- `POST /api/v1/tenants` -> `TenantCreateRequest` -> `TenantCreateResponse` (returns `api_key` once).
- `GET /api/v1/tenants/me` -> `TenantResponse`.
- `/api/v1/stores` CRUD (`StoreCreateRequest`, `StoreUpdateRequest`, `StoreResponse`, `StoreListResponse`), manual audit trigger (`StoreAuditTriggerRequest`), runs (`RunSummaryResponse`), incident status (`IncidentStatusUpdateRequest`).
- `/api/v1/billing`: `POST /checkout` (`BillingCheckoutRequest` -> `BillingCheckoutResponse`), `POST /portal` (`BillingPortalRequest` -> `BillingPortalResponse`), `GET /status` (`BillingSubscriptionStatusResponse`), `POST /webhook` (HMAC `Stripe-Signature` -> `BillingWebhookResponse`).

## Shared Enums
- `PlanTier`: `free | starter | professional | agency`
- `RunStatus`: `pending | running | healthy | incident_detected | password_protected | bot_challenge | error`
- `IncidentSeverity`: `critical | high | medium | low`
- `IncidentStatus`: `open | acknowledged | resolved`

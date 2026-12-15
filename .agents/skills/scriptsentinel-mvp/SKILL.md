---
name: scriptsentinel-mvp
description: >-
  Architecture reference and engineering runbook for the ScriptSentinel zero-footprint
  Shopify synthetic monitoring SaaS (Stages 1-4 completed). Use whenever working on
  ScriptSentinel: modifying the Playwright scanner, FastAPI backend, SQLAlchemy/Alembic
  schema, S3/R2 storage, SSIM visual diff, LiteLLM diagnostics, TaskIQ worker/scheduler,
  Resend/Slack alerts, Stripe billing, or the Next.js App Router frontend & PDF export.
---

# ScriptSentinel Engineering & Operations Runbook

Use this skill whenever developing, debugging, testing, or deploying **ScriptSentinel** (`c:\Users\neros\Documents\ScriptSentinel`), a zero-footprint B2B SaaS for synthetic Shopify storefront monitoring.

## Architecture & Implemented Modules (Stages 1–4 Completed)

- **Stage 1 — Infra & Playwright Scanner Engine (`backend/app/scanner/`)**:
  - Infra: `docker-compose.yml` (Postgres 16, Redis 7, MinIO + `minio-init`, plus `api`, `worker`, `scheduler`, and `frontend` under `profiles: ["full"]`), `backend/Dockerfile.api`, `backend/Dockerfile.worker` (`libatomic1` + Chromium), `frontend/Dockerfile`, `.env.example`, `backend/app/config.py`.
  - `ssrf_guard.py`: Strict `https://` + pre-connection DNS anti-SSRF guard + official Shopify Checkout whitelist (`<store>`, `*.myshopify.com`, `checkout.shopify.com`, `shop.app`) + Cloudflare `bot_challenge` detection.
  - `product_finder.py`: Self-healing `GET {store_url}/products.json?limit=10` (`available: true`) with `/password`, `bot_challenge`, and DOM fallback.
  - `fingerprints.json` & `fingerprints.py`: 58 Shopify third-party app CDN mappings with March 1, 2027 Theme App Extension migration hints.
  - `models.py` & `audit_store.py`: `StoreAuditor` + `BrowserManager` (`390x844` mobile & `1280x800` desktop, modal dismissal, Checkout Hijacking interception, `?shop=...myshopify.com` detection, SHA-256 hashing, `pageerror`, `404`/`410`, duplicate jQuery, fresh-context consensus re-test, 50-run Chromium recycling, healthy WebM deletion).
- **Stage 2 — Persistence, Diffing, Event-Driven AI & FastAPI (`backend/app/db/`, `services/`, `api/`)**:
  - `app/db/`: SQLAlchemy 2.x async models (`tenants`, `stores`, `runs`, `script_snapshots`, `incidents`) with native `UUID`/`JSONB` + SQLite test portability, `session.py`, and async Alembic (`backend/alembic.ini`, `alembic/env.py`, `alembic/versions/20261214_0001_initial_schema.py` with PostgreSQL GIN indexes).
  - `app/services/storage.py`: Async `S3StorageClient` (`boto3` via `asyncio.to_thread`) for MinIO/Cloudflare R2 (`public/audits/{token}/...` & `baselines/{store_id}/...`).
  - `app/services/visual_diff.py`: Local `scikit-image` SSIM comparator with dynamic-region masking and on-anomaly red-overlay PNG generation (zero AI cost).
  - `app/services/security_diff.py`: Cross-run SHA-256 mutation diffing (`SCRIPT_HASH_MUTATION`) with cache-buster URL canonicalization preserving `?shop=`.
  - `app/services/ai_diagnostics.py`: Strictly event-driven LiteLLM + Pydantic v2 diagnostics with full deterministic Shopify fallback (0 calls on healthy, `/password`, or `bot_challenge` runs).
  - `app/services/audit_pipeline.py`: End-to-end orchestration connecting scanner, diffs, S3 uploads, local artifact cleanup, AI diagnosis, DB persistence, and alerts.
  - `app/main.py` & `app/api/`: `GET /health`, `POST /api/v1/public/audit`, `GET /api/v1/public/audit/{token}`, `POST /api/v1/tenants`, `GET /api/v1/tenants/me`, authenticated CRUD `/api/v1/stores`, manual audits, runs, and incident status management.
- **Stage 3 — TaskIQ Worker, Scheduler, Alerts & Stripe Billing (`backend/app/worker/`, `services/`, `api/routes/billing.py`)**:
  - `app/worker/broker.py`, `scheduler.py`, `tasks.py`: Redis Streams broker (`RedisStreamBroker` + `RedisAsyncResultBackend`, `InMemoryBroker` in tests via `TASKIQ_IN_MEMORY=true`), 50-run Chromium worker lifecycle, idempotent `execute_audit_run_task`, anti-stampede `enqueue_due_stores`, and 3 `LabelScheduleSource` cron tiers (`*/15 * * * *` Agency 15m, `0 * * * *` Professional 1h, `0 */6 * * *` Starter/Free 6h).
  - `app/services/notifications.py`: Event-driven Resend HTML/text emails and Slack Block Kit webhooks (SSRF-validated with `follow_redirects=False` and `Incident.alert_sent_at` idempotency).
  - `app/services/billing.py` & `app/api/routes/billing.py`: Commercial plan catalog (Starter 39 €, Professional 89 €, Agency 229 €), Stripe Checkout Sessions, Customer Billing Portal, and HMAC-verified `POST /api/v1/billing/webhook` syncing tenant quotas, store cadences, and excess store pausing on downgrade/cancel.
- **Stage 4 — Next.js App Router Frontend & PDF Export (`frontend/`)**:
  - Next.js 15 App Router, React 19, TypeScript, Tailwind CSS, `@react-pdf/renderer`, Vitest + Testing Library.
  - Routes: `/` (Landing + instant free audit form with SSRF feedback & pricing), `/audit/[token]` (live polling, dual-viewport WebM video player, SSIM diff view, Checkout Redirect Chain, March 1, 2027 Script Tags table, SHA-256 inventory, AI diagnosis & PDF export), `/dashboard` (Client Dashboard + Stripe Billing + Incident resolution), `/agency` (Multi-store fleet view + co-branded PDF export).

## Mandatory Engineering & Security Invariants

1. **Zero `# TODO` or Stubs**: Implement every module completely. Never leave placeholder functions or mocked production logic.
2. **Strict Anti-SSRF Everywhere**: All external HTTP/Playwright requests AND outbound Slack webhook URLs must pass `SSRFGuard.validate_url()` (`https://` only, DNS resolved before connect, private/loopback/link-local/reserved IPs blocked, redirects checked or disabled).
3. **Checkout Safety**: Stop strictly before any payment step. Flag any checkout redirect outside `<store_domain>`, `*.myshopify.com`, `checkout.shopify.com`, `shop.app`.
4. **Isolation of Non-Outage States**: `/password` stores and Cloudflare `bot_challenge` pages must be isolated cleanly with zero outage incidents, zero AI calls, and zero alert dispatches.
5. **Consensus Anti-False-Positive**: Scheduled and manual monitored runs must re-test anomalies in a fresh `BrowserContext` before persisting incidents, retaining WebM video, or alerting.
6. **RAM & Cost Optimization**: Close every `BrowserContext` after use, recycle Chromium every 50 runs, delete WebM videos on healthy monitored runs, and invoke AI only on confirmed incidents, SHA-256 script mutations, or SSIM visual anomalies (always with deterministic fallback).
7. **Billing & Multi-Tenant Isolation**: Scope every `/api/v1/stores` query strictly to `current_tenant.id`, enforce plan store quotas and minimum check intervals, and verify `Stripe-Signature` cryptographically on `/api/v1/billing/webhook`.

## Local Development & Verification Commands (Windows PowerShell)

### Backend (`backend/` — 93 `pytest` tests + `ruff`)

```powershell
Set-Location "C:\Users\neros\Documents\ScriptSentinel\backend"
uv sync --python 3.12 --dev
uv run ruff check app tests alembic
uv run pytest -v
```

Run migrations, API, TaskIQ worker, and scheduler locally:

```powershell
Set-Location "C:\Users\neros\Documents\ScriptSentinel"
docker compose up -d postgres redis minio minio-init

Set-Location "C:\Users\neros\Documents\ScriptSentinel\backend"
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --port 8000
# Separate terminals (with $env:TASKIQ_ENABLED = "true" on the API):
uv run taskiq worker app.worker.broker:broker app.worker.tasks
uv run taskiq scheduler app.worker.scheduler:scheduler app.worker.tasks
```

### Frontend (`frontend/` — `tsc` + 10 `vitest` tests + `next build`)

```powershell
Set-Location "C:\Users\neros\Documents\ScriptSentinel\frontend"
npm install
npm run lint
npm test
npm run build
npm run dev
```

### Full Containerized Stack

```powershell
Set-Location "C:\Users\neros\Documents\ScriptSentinel"
docker compose --profile full up --build
```

## Change & Verification Workflow

1. Preserve existing contracts across `app/scanner/`, `app/api/schemas.py`, `app/worker/broker.py`, and `frontend/src/lib/types.ts`.
2. Add or update unit/integration tests in `backend/tests/` and/or `frontend/src/test/` for any behavioral change.
3. Verify zero `TODO`/`FIXME` stubs and run both suites to 100% pass before reporting completion:
   - Backend: `uv run ruff check app tests alembic` and `uv run pytest -v`
   - Frontend: `npm run lint`, `npm test`, and `npm run build`

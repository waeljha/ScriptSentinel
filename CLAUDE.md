# CLAUDE.md — ScriptSentinel Source of Truth

Zero-footprint B2B SaaS for synthetic Shopify storefront monitoring. 100% async acquisition (`/audit/[token]` + Stripe self-serve), zero injected RUM script, zero OAuth/Admin for initial audit.

## MVP Scope (Locked, >94% margin)
- Dual-viewport checkout 24/7 (`390x844` + `1280x800`), CDP collection, Script Tags (`?shop=`, March 1 2027), hijacking detection.
- SHA-256 diff, local `scikit-image` SSIM, anti-false-positive consensus (`bot_challenge` / `password_protected` isolated; whitelist `shop.app`, `pay.shopify.com`, `checkout.shopify.com`, `*.myshopify.com`, `<store>`).
- Event-driven LLM triage only (0 LLM calls on healthy/`password_protected`/`bot_challenge` runs), WebM R2 (TTL 7d), Stripe self-serve, agency PDF, passive `ai_readiness` micro-check.
- Excluded (V2): paid GEO Rank Tracker, multi-page crawler, code copilot.

## Runtime & Security Invariants
- Hetzner CX33 (8 Go RAM): Chromium only, `asyncio.Semaphore`, recycle browser every 50 runs, `libatomic1`, forbid Playwright `1.57`.
- Anti-SSRF multi-hop (`follow_redirects=False` bounded) + Playwright `page.route()` peer-IP checks.
- Strict `tenant_id` scoping on private routes; rate-limit, dedup 15m, Turnstile, Redis lock `SET lock:store:{id} 1 NX EX 300` on `POST /api/v1/public/audit`.
- No `# TODO`/placeholders; files < 350 lines; strict typing.

## Required Checks
- Backend: `uv run ruff check app tests alembic`, `uv run mypy app`, `uv run pytest`, `Gitleaks`, `Semgrep`.
- Frontend: `pnpm`, `Biome`, `Zod`, `tsc`, `vitest`, `next build`.

## Shared Docs
- Agent rules: [AGENTS.md](AGENTS.md)
- API contract: [docs/API_CONTRACT.md](docs/API_CONTRACT.md)
- Live state: [docs/STATE.md](docs/STATE.md)

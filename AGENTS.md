# AGENTS.md — ScriptSentinel Engineering Rules

1. Read `CLAUDE.md`, `AGENTS.md`, `docs/API_CONTRACT.md`, and `docs/STATE.md` before acting.
2. Work strictly within the scope assigned in `docs/STATE.md`. Never alter shared contracts (`backend/app/api/schemas.py`, `frontend/src/lib/types.ts`) without updating `docs/API_CONTRACT.md`.
3. End every turn by updating `docs/STATE.md` (5 lines max: fait, en cours, bloqué, prochain checkpoint, risques P0/P1).
4. Token hygiene: concise Caveman-style explanations (never truncate code/commands/JSON); prefer RTK filters and Repomix targeted maps over bulk file reads.
5. Allowed MCPs (3–6 max): `Context7`, `Playwright MCP` (filtered), `codebase-memory-mcp`/`Repomix`, `Postgres MCP Pro` (read-only), `GitHub MCP` (fine-grained read-only). Forbidden: `Filesystem`, `Git`, `Desktop Commander`, `Fetch`, `Sequential Thinking`, `Puppeteer`.
6. Supply-chain: keep 3–4 global skills max, archive others in `_skills_vault/`, activate project skills in `.agents/skills/`, audit third-party scripts before use.
7. Run relevant checks before reporting done and cite exact command results.

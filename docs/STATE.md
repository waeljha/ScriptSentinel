## Dernier checkpoint
- Dernière étape terminée : Phase 1.1 — Anti-SSRF durci (`ssrf_guard.py`, `pay.shopify.com`, `.shopifysvc.com`, handler Playwright + peer IP, 71 tests verts).
- Fichier en cours : `backend/app/api/routes/public_audit.py` & `backend/app/services/public_audit_guard.py`.
- Prochaine action : Phase 1.2 — Migration Alembic `0003`, rate-limit/dédup 15m/Turnstile, blocage `wait=True` public, TTL 7j et URLs signées 15m.

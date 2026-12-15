## Dernier checkpoint
- Dernière étape terminée : Phase 1.2 — Migration Alembic `0003`, `wait=True` ignoré en public, rate-limit/dédup 15m/Turnstile, TTL 7j (`410`) et URLs signées 15m + anti-IDOR (15 tests API/DB/Storage verts).
- Fichier en cours : `backend/app/scanner/browser_pool.py` & découpage modulaire scanner.
- Prochaine action : Phase 1.3 — Extraire `browser_pool.py`, `modal_dismiss.py`, `cdp_collector.py`, `consensus.py` (< 350 lignes/fichier) + sémaphore RAM.

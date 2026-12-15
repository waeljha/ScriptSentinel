# ScriptSentinel

**ScriptSentinel** est un SaaS B2B de surveillance synthétique **zero-footprint** (zéro script installé sur la boutique cliente) dédié aux marchands Shopify et aux agences e-commerce.

Il simule le parcours réel d'un acheteur sur **mobile (`390×844`)** et **desktop (`1280×800`)** — `Accueil → Page Produit → Ajout au panier → Clic Checkout` (avec arrêt strict avant tout paiement) — pour :
1. **Détecter le Checkout Hijacking** : alerter immédiatement si le bouton Checkout redirige hors de la liste blanche officielle (`<domaine-boutique>`, `*.myshopify.com`, `checkout.shopify.com`, `shop.app`).
2. **Auditer l'échéance Shopify Script Tags du 1er mars 2027** : recenser tous les scripts injectés via `?shop=...myshopify.com` et mapper automatiquement leurs domaines CDN vers les apps Shopify connues (`fingerprints.json`).
3. **Capturer les régressions silencieuses & mutations de code** : erreurs JS (`pageerror`), scripts tiers cassés (`404`/`410`), doublons jQuery, et calcul d'empreinte **SHA-256** de chaque script tiers.
4. **Fournir une preuve partageable (`/audit/[token]`)** : preuve vidéo WebM, captures annotées, inventaire de migration 2027 et diagnostic IA structuré (déclenché uniquement en cas d'anomalie confirmée).

---

## Choix technologiques & justifications

| Brique | Choix retenu | Justification |
| :--- | :--- | :--- |
| **Backend API & Validation** | **Python 3.12+**, **FastAPI**, **Pydantic v2**, **httpx**, **`uv`** | Typage strict natif, validation rapide en Rust (`pydantic-core`), client HTTP entièrement async avec contrôle fin des redirections (anti-SSRF), et résolution de dépendances ultra-rapide via `uv`. |
| **Automatisation Navigateur & Réseau** | **Playwright (`>=1.58`, latest stable)** + Chromium headless (`libatomic1`) | API async fiable, interception réseau/réponses native, enregistrement vidéo WebM intégré. Politique anti-fuite RAM stricte : contextes éphémères détruits après chaque run, `service_workers="block"` (contourne les fuites `CRBrowserContext`), et recyclage complet du processus Chromium toutes les **50 exécutions**. |
| **File de tâches & Scheduler** | **TaskIQ + `taskiq-redis`** (Redis Streams) | Natif `asyncio` (partage le même modèle asynchrone que FastAPI, SQLAlchemy async et Playwright, contrairement à Celery), support natif du scheduler périodique (paliers 6h / 1h / 15 min) et broker Redis Streams durable. |
| **Base de données & Migrations** | **PostgreSQL 16**, **SQLAlchemy 2.x async (`asyncpg`)**, **Alembic** | Robustesse ACID, indexation JSONB/GIN pour les métadonnées d'audit et snapshots SHA-256, driver `asyncpg` haute performance et migrations versionnées. |
| **Comparaison visuelle sans coût IA** | **`scikit-image` (SSIM)** + **Pillow** + **NumPy** | Mesure locale déterministe (Structural Similarity Index) à coût nul pour ne déclencher les modèles IA vision/code que lorsqu'un vrai changement visuel ou DOM est confirmé. |
| **Stockage Objet S3** | **Cloudflare R2** (prod) / **MinIO** (local Docker) via `aioboto3`/`boto3` | API 100 % compatible S3 avec **0 € de frais d'egress** en production pour diffuser les vidéos WebM sur `/audit/[token]`, et parité complète en local avec MinIO. |
| **Couche IA événementielle** | **`pydantic-ai` + `litellm`** (avec fallback déterministe) | Abstraction multi-modèles (Claude, GPT, Gemini) garantissant des sorties JSON strictement validées par Pydantic v2, avec repli déterministe basé sur règles si l'API IA est indisponible ou non configurée. |
| **Frontend & UI** | **Next.js (App Router)**, **TypeScript**, **Tailwind CSS**, **shadcn/ui**, **`@react-pdf/renderer`** | SSR/ISR rapide pour la landing page et les rapports publics `/audit/[token]`, composants accessibles, et génération PDF propre côté Agence. |
| **Notifications & Paiements** | **Resend**, **Webhooks Slack**, **Stripe SDK** | Délivrabilité email moderne avec templates React/HTML, alertes Slack instantanées, et gestion complète des abonnements (Starter 39 €, Professional 89 €, Agency 229 €) + Customer Portal. |

---

## Architecture du dépôt

```text
ScriptSentinel/
├── docker-compose.yml          # PostgreSQL 16, Redis 7, MinIO + bucket init, API & Worker
├── .env.example                # Variables d'environnement documentées
├── backend/
│   ├── pyproject.toml          # Dépendances Python (uv)
│   ├── Dockerfile.api          # Image API FastAPI
│   ├── Dockerfile.worker       # Image Worker Playwright + libatomic1
│   ├── app/
│   │   ├── config.py           # Configuration Pydantic Settings
│   │   └── scanner/
│   │       ├── models.py       # Schémas Pydantic v2 des résultats de scan
│   │       ├── fingerprints.json # Base CDN -> Apps Shopify (50+ apps)
│   │       ├── fingerprints.py # Moteur de correspondance CDN/App
│   │       ├── ssrf_guard.py   # Protection Anti-SSRF & Whitelist Checkout
│   │       ├── product_finder.py # Découverte self-healing (/products.json)
│   │       └── audit_store.py  # Moteur Playwright, BrowserPool (50 runs) & Consensus
│   └── tests/
│       ├── test_ssrf_guard.py
│       ├── test_product_finder.py
│       ├── test_fingerprints.py
│       └── test_audit_store.py # Tests Playwright E2E (?shop=, SHA-256, hijack .top, consensus)
└── frontend/                   # (Étape 4) Application Next.js App Router
```

---

## Installation & Lancement en local

### Prérequis
- **Python 3.12+** et **`uv`** (`https://docs.astral.sh/uv/`)
- **Docker & Docker Compose** (pour PostgreSQL, Redis et MinIO)

### 1. Configuration des variables d'environnement
```bash
cp .env.example .env
```

### 2. Installation des dépendances backend & navigateur Chromium
```bash
cd backend
uv sync --dev
uv run playwright install chromium
```
*(Sous Linux/Docker, exécuter également `uv run playwright install-deps chromium` qui inclut `libatomic1`.)*

### 3. Lancer la suite de tests (Étape 1)
```bash
cd backend
uv run pytest -v
```

### 4. Démarrer l'infrastructure Docker (Postgres, Redis, MinIO)
```bash
docker compose up -d postgres redis minio minio-init
```
- **PostgreSQL** : `localhost:5432`
- **Redis** : `localhost:6379`
- **MinIO API** : `http://localhost:9000` (Console : `http://localhost:9001`, identifiants dans `.env`)

---

## Feuille de route MVP
- [x] **Étape 1** : Initialisation Docker, configuration, moteur complet du scanner (`ssrf_guard.py`, `product_finder.py`, `audit_store.py`, `fingerprints.json`) et suite `pytest`.
- [x] **Étape 2** : Modèles SQLAlchemy + Alembic, stockage S3/R2, comparateur SSIM, diff sécurité + IA événementielle, API FastAPI.
- [x] **Étape 3** : Worker asynchrone TaskIQ, scheduler 6h/1h/15min, alertes Email/Slack et abonnements Stripe.
- [x] **Étape 4** : Frontend Next.js (Landing, `/audit/[token]`, Dashboard Client, vue Agence + export PDF).

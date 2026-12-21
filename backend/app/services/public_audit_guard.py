"""Anti-abuse protections for `POST /api/v1/public/audit`.

Enforces:
1. Optional Cloudflare Turnstile Siteverify (`TURNSTILE_SECRET_KEY`).
2. Per-IP and per-domain rate limiting (Redis primary + thread-safe in-memory fallback).
3. 15-minute domain deduplication cache (Redis + PostgreSQL/SQLite query) preventing
   duplicate Chromium runs on the same storefront.
"""

from __future__ import annotations

import ipaddress
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import redis.asyncio as aioredis
import structlog
from fastapi import HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db.models import AuditRun, RunTrigger
from app.scanner.models import ScanStatus

logger = structlog.get_logger(__name__)

STALE_IN_FLIGHT_SECONDS = 300


def _is_stale_in_flight(run: AuditRun, *, now: datetime) -> bool:
    if run.status not in {"pending", "running"}:
        return False
    ref = now if now.tzinfo else now.replace(tzinfo=UTC)
    started = run.started_at or run.created_at
    if started is None:
        return False
    started_utc = started if started.tzinfo else started.replace(tzinfo=UTC)
    return (ref - started_utc).total_seconds() >= STALE_IN_FLIGHT_SECONDS


def _is_trusted_proxy(peer_ip: str, trusted_entries: list[str]) -> bool:
    """Return True iff `peer_ip` matches an explicit IP or CIDR in `trusted_entries`."""
    if not peer_ip or not trusted_entries:
        return False
    cleaned_peer = peer_ip.strip()
    try:
        peer_addr = ipaddress.ip_address(cleaned_peer)
    except ValueError:
        return cleaned_peer in {e.strip() for e in trusted_entries if e.strip()}

    for raw_entry in trusted_entries:
        entry = raw_entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if peer_addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif peer_addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def extract_client_ip(request: Request, *, settings: Settings | None = None) -> str:
    """Extract client IP, trusting proxy headers ONLY when the peer is in `TRUSTED_PROXY_IPS`."""
    peer_ip = request.client.host.strip() if (request.client and request.client.host) else ""
    cfg = settings or getattr(request.app.state, "settings", None) or get_settings()
    if _is_trusted_proxy(peer_ip, cfg.trusted_proxy_ips):
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip and cf_ip.strip():
            return cf_ip.strip()
        xff = request.headers.get("x-forwarded-for")
        if xff and xff.strip():
            first_hop = xff.split(",")[0].strip()
            if first_hop:
                return first_hop
    return peer_ip or "unknown"


class PublicAuditGuard:
    """Rate limiter, 15-minute deduplicator, and Cloudflare Turnstile verifier."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        redis_client: Any | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._redis_override = redis_client
        self._lazy_redis: Any | None = None
        self._redis_backoff_until: float = 0.0
        self._http_transport = http_transport
        # In-memory fallback buckets: key -> (count, expires_monotonic)
        self._mem_counters: dict[str, tuple[int, float]] = {}
        self._mem_dedup: dict[str, tuple[str, float]] = {}

    def _get_redis(self) -> Any | None:
        if self._redis_override is not None:
            return self._redis_override
        if self._settings.environment == "test":
            return None
        if time.monotonic() < self._redis_backoff_until:
            return None
        if self._lazy_redis is None and self._settings.redis_url:
            self._lazy_redis = aioredis.from_url(
                self._settings.redis_url,
                encoding="utf-8",
                decode_responses=True,
                protocol=2,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
            )
        return self._lazy_redis

    def _trip_redis_backoff(self) -> None:
        self._redis_backoff_until = time.monotonic() + 60.0

    async def verify_turnstile(
        self,
        *,
        turnstile_token: str | None,
        client_ip: str,
    ) -> None:
        """Validate Cloudflare Turnstile token when `TURNSTILE_SECRET_KEY` is configured."""
        secret = (self._settings.turnstile_secret_key or "").strip()
        if not secret:
            return

        token = (turnstile_token or "").strip()
        if not token:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vérification anti-bot Cloudflare Turnstile requise.",
            )

        try:
            async with httpx.AsyncClient(
                timeout=5.0,
                transport=self._http_transport,
                follow_redirects=False,
            ) as client:
                resp = await client.post(
                    self._settings.turnstile_verify_url,
                    data={
                        "secret": secret,
                        "response": token,
                        "remoteip": client_ip,
                    },
                )
            payload = resp.json() if resp.status_code == 200 else {}
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("turnstile_siteverify_error", error=str(exc))
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Service de vérification Cloudflare Turnstile temporairement indisponible.",
            ) from exc

        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Échec de la vérification anti-bot Cloudflare Turnstile.",
            )

    async def _increment_counter(self, key: str, window_seconds: int) -> int:
        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                count = int(await redis_conn.incr(key))
                if count == 1:
                    await redis_conn.expire(key, window_seconds)
                return count
            except Exception as exc:  # noqa: BLE001 — degrade gracefully to local memory limiter
                self._trip_redis_backoff()
                logger.warning("public_audit_redis_ratelimit_fallback", error=str(exc))

        now_mono = time.monotonic()
        existing = self._mem_counters.get(key)
        if existing is None or existing[1] <= now_mono:
            self._mem_counters[key] = (1, now_mono + window_seconds)
            return 1
        next_count = existing[0] + 1
        self._mem_counters[key] = (next_count, existing[1])
        return next_count

    async def enforce_rate_limits(self, *, client_ip: str, store_domain: str) -> None:
        """Enforce per-IP and per-domain rate limits on `POST /api/v1/public/audit`."""
        window = self._settings.public_audit_rate_window_seconds
        norm_ip = (client_ip or "unknown").strip().lower()
        norm_domain = store_domain.strip().lower()

        ip_count = await self._increment_counter(
            f"scriptsentinel:rl:ip:{norm_ip}", window
        )
        if ip_count > self._settings.public_audit_rate_limit_per_ip:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Limite atteinte ({self._settings.public_audit_rate_limit_per_ip} audits/heure "
                    "par adresse IP). Réessayez ultérieurement."
                ),
            )

        domain_count = await self._increment_counter(
            f"scriptsentinel:rl:domain:{norm_domain}", window
        )
        if domain_count > self._settings.public_audit_rate_limit_per_domain:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Limite atteinte pour '{norm_domain}' "
                    f"({self._settings.public_audit_rate_limit_per_domain} audits publics/heure)."
                ),
            )

    async def enforce_tenant_registration_rate_limit(self, *, client_ip: str) -> None:
        """Enforce per-IP rate limiting on `POST /api/v1/tenants` to block mass account creation."""
        window = self._settings.tenant_create_rate_window_seconds
        norm_ip = (client_ip or "unknown").strip().lower()
        count = await self._increment_counter(
            f"scriptsentinel:rl:tenant_create:ip:{norm_ip}", window
        )
        if count > self._settings.tenant_create_rate_limit_per_ip:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    "Trop de créations de compte depuis cette adresse IP. "
                    "Réessayez ultérieurement."
                ),
            )

    async def enforce_auth_rate_limit(
        self,
        *,
        scope: str,
        client_ip: str,
        limit: int = 20,
        window_seconds: int = 900,
    ) -> None:
        """Protect login and magic-link endpoints against credential stuffing and abuse."""
        norm_ip = (client_ip or "unknown").strip().lower()
        count = await self._increment_counter(
            f"scriptsentinel:rl:auth:{scope}:{norm_ip}", window_seconds
        )
        if count > limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Trop de tentatives d'authentification. Réessayez dans quelques minutes.",
            )

    async def find_recent_deduplicated_run(
        self,
        session: AsyncSession,
        *,
        store_domain: str,
        now: datetime | None = None,
    ) -> AuditRun | None:
        """Return an active or completed public audit for `store_domain` within the 15-min TTL."""
        ttl = self._settings.public_audit_dedup_ttl_seconds
        if ttl <= 0:
            return None

        ref_now = now or datetime.now(UTC)
        norm_domain = store_domain.strip().lower()
        cache_key = f"scriptsentinel:dedup:public:{norm_domain}"

        # 1. Fast Redis / memory lookup by cached run_id
        cached_run_id: str | None = None
        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                val = await redis_conn.get(cache_key)
                if isinstance(val, str) and val:
                    cached_run_id = val
            except Exception as exc:  # noqa: BLE001
                self._trip_redis_backoff()
                logger.debug("public_audit_redis_dedup_get_warning", error=str(exc))
        else:
            mem_hit = self._mem_dedup.get(cache_key)
            if mem_hit is not None and mem_hit[1] > time.monotonic():
                cached_run_id = mem_hit[0]

        if cached_run_id:
            try:
                parsed_id = uuid.UUID(cached_run_id)
                cached_run = (
                    await session.execute(select(AuditRun).where(AuditRun.id == parsed_id))
                ).scalar_one_or_none()
                if (
                    cached_run is not None
                    and cached_run.status != ScanStatus.ERROR.value
                    and not _is_stale_in_flight(cached_run, now=ref_now)
                    and not is_public_audit_expired(cached_run, self._settings, now=ref_now)
                ):
                    return cached_run
            except ValueError:
                pass

        # 2. Authoritative DB check within the deduplication window
        cutoff = ref_now - timedelta(seconds=ttl)
        stmt = (
            select(AuditRun)
            .where(
                AuditRun.trigger == RunTrigger.PUBLIC_AUDIT.value,
                AuditRun.store_domain == norm_domain,
                AuditRun.status != ScanStatus.ERROR.value,
                AuditRun.created_at >= cutoff,
            )
            .order_by(desc(AuditRun.created_at))
            .limit(1)
        )
        run = (await session.execute(stmt)).scalar_one_or_none()
        if (
            run is not None
            and not _is_stale_in_flight(run, now=ref_now)
            and not is_public_audit_expired(run, self._settings, now=ref_now)
        ):
            await self.record_deduplicated_run(store_domain=norm_domain, run_id=run.id)
            return run
        return None

    async def record_deduplicated_run(self, *, store_domain: str, run_id: uuid.UUID) -> None:
        """Cache `run_id` for `store_domain` for `public_audit_dedup_ttl_seconds` (15 min)."""
        ttl = self._settings.public_audit_dedup_ttl_seconds
        if ttl <= 0:
            return
        cache_key = f"scriptsentinel:dedup:public:{store_domain.strip().lower()}"
        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                await redis_conn.set(cache_key, str(run_id), ex=ttl)
                return
            except Exception as exc:  # noqa: BLE001
                self._trip_redis_backoff()
                logger.debug("public_audit_redis_dedup_set_warning", error=str(exc))

        self._mem_dedup[cache_key] = (str(run_id), time.monotonic() + ttl)


def is_public_audit_expired(
    run: AuditRun,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> bool:
    """Return True if a public share token has exceeded its 7-day retention TTL."""
    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)

    if run.expires_at is not None:
        exp = run.expires_at if run.expires_at.tzinfo else run.expires_at.replace(tzinfo=UTC)
        return ref_now >= exp

    if run.trigger == RunTrigger.PUBLIC_AUDIT.value and run.created_at is not None:
        created = (
            run.created_at if run.created_at.tzinfo else run.created_at.replace(tzinfo=UTC)
        )
        return ref_now >= (created + timedelta(days=settings.public_audit_token_ttl_days))

    return False

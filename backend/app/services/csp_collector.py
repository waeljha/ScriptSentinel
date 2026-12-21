"""CSP collector token provisioning, rate limiting, grouping persistence, and alert evaluation."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import redis.asyncio as aioredis
import structlog
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import (
    decrypt_secret,
    encrypt_secret,
    generate_csp_ingest_token,
    hash_csp_ingest_token,
)
from app.config import Settings, get_settings
from app.db.csp_models import CspObservedPage, CspTriageStatus, CspViolationGroup
from app.db.models import Store
from app.services.csp_normalizer import NormalizedCspReport, parse_csp_payload

logger = structlog.get_logger(__name__)


@dataclass(slots=True)
class AlertTriggerCandidate:
    """A grouped CSP violation that crossed noise-suppression rules and should notify team channels."""

    group: CspViolationGroup
    reason: str
    is_new_group: bool
    is_regression: bool


@dataclass(slots=True)
class CspIngestResult:
    """Telemetry returned after ingesting a raw CSP collector request."""

    accepted: int = 0
    malformed: int = 0
    ignored: int = 0
    truncated: int = 0
    new_groups: int = 0
    alert_candidates: list[AlertTriggerCandidate] = field(default_factory=list)


def ensure_store_csp_token(store: Store, *, settings: Settings, force_rotate: bool = False) -> str:
    """Return the plaintext CSP collector token for `store`, provisioning or rotating as needed."""
    if not force_rotate and store.csp_ingest_token_encrypted and store.csp_ingest_token_hash:
        try:
            return decrypt_secret(store.csp_ingest_token_encrypted, secret_key=settings.secret_key)
        except ValueError:
            logger.warning("csp_ingest_token_decrypt_failed_rotating", store_id=str(store.id))

    raw_token, token_hash = generate_csp_ingest_token()
    store.csp_ingest_token_hash = token_hash
    store.csp_ingest_token_encrypted = encrypt_secret(raw_token, secret_key=settings.secret_key)
    return raw_token


def build_collector_url(ingest_token: str, *, settings: Settings, request_base_url: str | None = None) -> str:
    """Construct the hosted CSP collector endpoint URL for a project."""
    base = (settings.public_api_url or request_base_url or f"http://localhost:{settings.api_port}").rstrip("/")
    return f"{base}/api/v1/csp/collect/{ingest_token}"


async def resolve_store_by_ingest_token(session: AsyncSession, ingest_token: str) -> Store | None:
    """Look up a project strictly by hashed collector token (never trusting report body fields)."""
    token = ingest_token.strip()
    if len(token) < 16 or len(token) > 128:
        return None
    token_hash = hash_csp_ingest_token(token)
    stmt = select(Store).where(Store.csp_ingest_token_hash == token_hash, Store.is_active.is_(True))
    return (await session.execute(stmt)).scalar_one_or_none()


class CspCollectorRateLimiter:
    """Per-token and per-IP sliding-window rate limiter (Redis primary + memory fallback)."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        redis_client: Any | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._redis_override = redis_client
        self._lazy_redis: Any | None = None
        self._redis_backoff_until: float = 0.0
        self._mem_counters: dict[str, tuple[int, float]] = {}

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

    async def _incr(self, key: str, window_seconds: int = 60) -> int:
        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                count = int(await redis_conn.incr(key))
                if count == 1:
                    await redis_conn.expire(key, window_seconds)
                return count
            except Exception as exc:  # noqa: BLE001 — degrade gracefully to memory limiter
                self._redis_backoff_until = time.monotonic() + 60.0
                logger.warning("csp_collector_redis_ratelimit_fallback", error=str(exc))

        now_mono = time.monotonic()
        existing = self._mem_counters.get(key)
        if existing is None or existing[1] <= now_mono:
            self._mem_counters[key] = (1, now_mono + window_seconds)
            return 1
        next_val = existing[0] + 1
        self._mem_counters[key] = (next_val, existing[1])
        return next_val

    async def check(self, *, token_hash: str, client_ip: str) -> None:
        """Raise HTTP 429 when token or IP exceeds its per-minute report quota."""
        token_count = await self._incr(f"csp:rl:tok:{token_hash[:16]}", 60)
        if token_count > self._settings.csp_rate_limit_per_token_per_minute:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="CSP collector token rate limit exceeded.",
            )
        ip_count = await self._incr(f"csp:rl:ip:{client_ip}", 60)
        if ip_count > self._settings.csp_rate_limit_per_ip_per_minute:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="CSP collector IP rate limit exceeded.",
            )


def _evaluate_group_alert_reason(
    *,
    group: CspViolationGroup,
    is_new: bool,
    is_regression: bool,
    threshold: int,
    cooldown_minutes: int,
    now: datetime,
) -> str | None:
    """Decide whether a violation group should trigger an alert and explain clearly why."""
    if group.status in {CspTriageStatus.EXPECTED.value, CspTriageStatus.IGNORED.value}:
        return None

    effective_threshold = max(1, threshold)
    if group.occurrences_count < effective_threshold:
        return None

    if is_regression:
        return "Régression : violation réapparue après résolution"

    if group.last_alerted_at is None:
        if is_new and effective_threshold == 1:
            return "Nouvelle violation CSP détectée"
        return f"Seuil atteint ({group.occurrences_count} occurrence(s), seuil {effective_threshold})"

    last_alerted = (
        group.last_alerted_at
        if group.last_alerted_at.tzinfo is not None
        else group.last_alerted_at.replace(tzinfo=UTC)
    )
    cooldown = timedelta(minutes=max(1, cooldown_minutes))
    if now - last_alerted < cooldown:
        return None

    new_since_last = group.occurrences_count - group.last_alerted_count
    if new_since_last < effective_threshold:
        return None

    return (
        f"Rappel après fenêtre de silence ({cooldown_minutes} min) : "
        f"+{new_since_last} nouvelle(s) occurrence(s)"
    )


async def _upsert_observed_page(
    session: AsyncSession,
    *,
    store: Store,
    report: NormalizedCspReport,
    now: datetime,
    cache: dict[str, CspObservedPage],
) -> None:
    if not report.normalized_document_url or not report.document_path:
        return
    key = report.normalized_document_url
    page = cache.get(key)
    if page is None:
        stmt = select(CspObservedPage).where(
            CspObservedPage.store_id == store.id,
            CspObservedPage.normalized_url == key,
        )
        page = (await session.execute(stmt)).scalar_one_or_none()
        if page is None:
            page = CspObservedPage(
                store_id=store.id,
                tenant_id=store.tenant_id,
                normalized_url=key,
                path=report.document_path,
                source="csp_report",
                violation_count=0,
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(page)
        cache[key] = page
    page.violation_count += 1
    page.last_seen_at = now


async def ingest_csp_reports(
    session: AsyncSession,
    *,
    store: Store,
    raw_body: bytes,
    max_reports: int = 50,
    now: datetime | None = None,
) -> CspIngestResult:
    """Parse, normalize, group, and persist incoming CSP violation reports for `store`."""
    ts = now or datetime.now(UTC)
    parsed = parse_csp_payload(raw_body, max_reports=max_reports)
    result = CspIngestResult(
        malformed=parsed.malformed_count,
        ignored=parsed.ignored_count,
        truncated=parsed.truncated_count,
    )
    if not parsed.reports:
        return result

    fingerprints = {r.fingerprint for r in parsed.reports}
    existing_rows = (
        (
            await session.execute(
                select(CspViolationGroup).where(
                    CspViolationGroup.store_id == store.id,
                    CspViolationGroup.fingerprint.in_(fingerprints),
                )
            )
        )
        .scalars()
        .all()
    )
    groups_by_fp: dict[str, CspViolationGroup] = {g.fingerprint: g for g in existing_rows}
    new_fps: set[str] = set()
    regressed_fps: set[str] = set()
    touched_fps: set[str] = set()
    page_cache: dict[str, CspObservedPage] = {}

    for report in parsed.reports:
        group = groups_by_fp.get(report.fingerprint)
        if group is None:
            group = CspViolationGroup(
                store_id=store.id,
                tenant_id=store.tenant_id,
                fingerprint=report.fingerprint,
                grouping_key=report.grouping_key,
                effective_directive=report.effective_directive,
                violated_directive=report.violated_directive,
                blocked_resource=report.blocked_resource,
                blocked_host=report.blocked_host,
                disposition=report.disposition,
                document_host=report.document_host,
                sample_document_path=report.document_path,
                sample_source_file=report.source_file,
                sample_line_number=report.line_number,
                sample_column_number=report.column_number,
                sample_script_snippet=report.script_snippet,
                sample_report_format=report.report_format,
                status=CspTriageStatus.NEW.value,
                occurrences_count=1,
                first_seen_at=ts,
                last_seen_at=ts,
                created_at=ts,
                updated_at=ts,
            )
            session.add(group)
            groups_by_fp[report.fingerprint] = group
            new_fps.add(report.fingerprint)
            result.new_groups += 1
        else:
            group.occurrences_count += 1
            group.last_seen_at = ts
            group.updated_at = ts
            if report.document_path and not group.sample_document_path:
                group.sample_document_path = report.document_path
            if report.source_file and not group.sample_source_file:
                group.sample_source_file = report.source_file
                group.sample_line_number = report.line_number
                group.sample_column_number = report.column_number
            if report.script_snippet and not group.sample_script_snippet:
                group.sample_script_snippet = report.script_snippet
            if group.status == CspTriageStatus.RESOLVED.value:
                group.status = CspTriageStatus.NEW.value
                regressed_fps.add(report.fingerprint)

        touched_fps.add(report.fingerprint)
        result.accepted += 1
        await _upsert_observed_page(session, store=store, report=report, now=ts, cache=page_cache)

    store.csp_last_report_at = ts
    store.csp_total_reports_received = int(store.csp_total_reports_received or 0) + result.accepted
    await session.flush()

    for fp in touched_fps:
        grp = groups_by_fp[fp]
        reason = _evaluate_group_alert_reason(
            group=grp,
            is_new=fp in new_fps,
            is_regression=fp in regressed_fps,
            threshold=int(store.csp_alert_threshold or 1),
            cooldown_minutes=int(store.csp_alert_cooldown_minutes or 60),
            now=ts,
        )
        if reason is not None:
            result.alert_candidates.append(
                AlertTriggerCandidate(
                    group=grp,
                    reason=reason,
                    is_new_group=fp in new_fps,
                    is_regression=fp in regressed_fps,
                )
            )

    return result

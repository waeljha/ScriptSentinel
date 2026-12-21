"""TaskIQ async worker tasks and periodic tier dispatchers (15m Agency / 1h Pro / 6h Starter)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import redis.asyncio as aioredis
import structlog
from sqlalchemy import asc, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from taskiq import Context, TaskiqDepends

from app.api.security import generate_public_token
from app.config import Settings, get_settings
from app.db.models import (
    PLAN_LIMITS,
    AuditRun,
    PlanTier,
    RunTrigger,
    Store,
    SubscriptionStatus,
    Tenant,
)
from app.scanner.models import ScanStatus
from app.services.audit_pipeline import AuditPipeline
from app.services.billing_quotas import (
    count_tenant_monthly_runs,
    enforce_grace_period_if_expired,
    is_grace_period_expired,
    monthly_run_limit_for_plan,
)
from app.worker.broker import broker, ensure_worker_resources

logger = structlog.get_logger(__name__)

EnqueueRunFn = Callable[[uuid.UUID], Awaitable[None]]

TERMINAL_RUN_STATUSES: frozenset[str] = frozenset(
    {
        ScanStatus.HEALTHY.value,
        ScanStatus.INCIDENT_DETECTED.value,
        ScanStatus.PASSWORD_PROTECTED.value,
        ScanStatus.BOT_CHALLENGE.value,
        ScanStatus.ERROR.value,
    }
)

BLOCKED_SUBSCRIPTION_STATUSES: frozenset[str] = frozenset(
    {
        SubscriptionStatus.CANCELED.value,
    }
)

IN_FLIGHT_STALE_MINUTES = 30

_RELEASE_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""


class StoreExecutionLock:
    """Distributed Redis `SET NX EX` lock per `store_id` with local in-process fallback."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        redis_client: Any | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._redis_override = redis_client
        self._lazy_redis: Any | None = None
        self._local_locks: dict[str, str] = {}

    def _get_redis(self) -> Any | None:
        if self._redis_override is not None:
            return self._redis_override
        if self._settings.environment == "test" or self._settings.taskiq_in_memory:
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

    @staticmethod
    def _key(store_id: uuid.UUID) -> str:
        return f"lock:store:{store_id}"

    async def acquire(self, store_id: uuid.UUID, *, ttl_seconds: int | None = None) -> str | None:
        """Acquire exclusive lock via `SET lock:store:{id} 1 NX EX 300`; returns `'1'` or `None`."""
        ttl = ttl_seconds or self._settings.store_lock_ttl_seconds
        key = self._key(store_id)
        token = "1"

        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                acquired = await redis_conn.set(key, token, nx=True, ex=ttl)
                return token if acquired else None
            except Exception as exc:  # noqa: BLE001 — degrade gracefully to process-local lock
                logger.warning("store_redis_lock_fallback", store_id=str(store_id), error=str(exc))

        if key in self._local_locks:
            return None
        self._local_locks[key] = token
        return token

    async def release(self, store_id: uuid.UUID, token: str) -> None:
        """Atomically release `store_id` lock only if still owned by `token`."""
        key = self._key(store_id)
        redis_conn = self._get_redis()
        if redis_conn is not None:
            try:
                await redis_conn.eval(_RELEASE_LOCK_LUA, 1, key, token)
                return
            except Exception as exc:  # noqa: BLE001
                logger.debug("store_redis_unlock_warning", store_id=str(store_id), error=str(exc))

        if self._local_locks.get(key) == token:
            del self._local_locks[key]

    @asynccontextmanager
    async def hold(
        self, store_id: uuid.UUID, *, ttl_seconds: int | None = None
    ) -> AsyncIterator[bool]:
        token = await self.acquire(store_id, ttl_seconds=ttl_seconds)
        if token is None:
            yield False
            return
        try:
            yield True
        finally:
            await self.release(store_id, token)


_default_store_lock = StoreExecutionLock()


def _effective_interval_minutes(store: Store, tenant: Tenant) -> int:
    """Enforce plan minimum check interval even if a store has an outdated interval value."""
    try:
        plan_min = PLAN_LIMITS[PlanTier(tenant.plan)][1]
    except ValueError:
        plan_min = 360
    return max(store.check_interval_minutes, plan_min)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def is_store_due_for_check(
    store: Store,
    tenant: Tenant,
    *,
    now: datetime,
    min_interval_exclusive: int | None = None,
    max_interval_inclusive: int | None = None,
) -> bool:
    """Determine whether an active store is due for its scheduled synthetic audit."""
    if not store.is_active or not tenant.is_active:
        return False

    # Paid plans with canceled subscriptions or expired 7-day payment grace stop scheduled runs;
    # active / trialing / free / past_due (inside 7-day grace window) remain eligible.
    if is_grace_period_expired(tenant, now=now):
        return False
    if (
        tenant.plan != PlanTier.FREE.value
        and tenant.subscription_status in BLOCKED_SUBSCRIPTION_STATUSES
    ):
        return False

    effective_interval = _effective_interval_minutes(store, tenant)
    if min_interval_exclusive is not None and effective_interval <= min_interval_exclusive:
        return False
    if max_interval_inclusive is not None and effective_interval > max_interval_inclusive:
        return False

    if store.last_checked_at is None:
        return True

    last_checked = _ensure_utc(store.last_checked_at)
    due_at = last_checked + timedelta(minutes=effective_interval)
    return _ensure_utc(now) >= due_at


async def _default_enqueue_run(run_id: uuid.UUID) -> None:
    await execute_audit_run_task.kiq(str(run_id))


async def enqueue_due_stores(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    min_interval_exclusive: int | None = None,
    max_interval_inclusive: int | None = None,
    enqueue_fn: EnqueueRunFn | None = None,
    batch_limit: int = 200,
) -> list[uuid.UUID]:
    """Find due active stores, create pending scheduled `AuditRun` rows, and kick worker tasks."""
    reference_now = _ensure_utc(now or datetime.now(UTC))
    kick = enqueue_fn or _default_enqueue_run

    stmt = (
        select(Store, Tenant)
        .join(Tenant, Store.tenant_id == Tenant.id)
        .where(Store.is_active.is_(True), Tenant.is_active.is_(True))
        .order_by(asc(Store.last_checked_at))
        .limit(batch_limit)
    )
    rows = (await session.execute(stmt)).all()
    if not rows:
        return []

    # Guard against overlapping runs: find stores with a recent pending/running run
    recent_cutoff = reference_now - timedelta(minutes=IN_FLIGHT_STALE_MINUTES)
    candidate_store_ids = [row[0].id for row in rows]
    in_flight_rows = (
        await session.execute(
            select(AuditRun.store_id).where(
                AuditRun.store_id.in_(candidate_store_ids),
                AuditRun.status.in_(["pending", "running"]),
                AuditRun.created_at >= recent_cutoff,
            )
        )
    ).all()
    in_flight_store_ids = {r[0] for r in in_flight_rows if r[0] is not None}

    created_runs: list[AuditRun] = []
    grace_dirty = False
    checked_tenants: set[uuid.UUID] = set()
    tenant_monthly_counts: dict[uuid.UUID, int] = {}

    for store, tenant in rows:
        if tenant.id not in checked_tenants:
            checked_tenants.add(tenant.id)
            if await enforce_grace_period_if_expired(session, tenant, now=reference_now):
                grace_dirty = True

        if store.id in in_flight_store_ids:
            continue
        if not is_store_due_for_check(
            store,
            tenant,
            now=reference_now,
            min_interval_exclusive=min_interval_exclusive,
            max_interval_inclusive=max_interval_inclusive,
        ):
            continue

        monthly_limit = monthly_run_limit_for_plan(tenant.plan)
        if monthly_limit is not None:
            if tenant.id not in tenant_monthly_counts:
                tenant_monthly_counts[tenant.id] = await count_tenant_monthly_runs(
                    session, tenant.id, now=reference_now
                )
            if tenant_monthly_counts[tenant.id] >= monthly_limit:
                logger.info(
                    "scheduled_audit_skipped_monthly_quota_reached",
                    tenant_id=str(tenant.id),
                    store_id=str(store.id),
                    used=tenant_monthly_counts[tenant.id],
                    limit=monthly_limit,
                )
                continue
            tenant_monthly_counts[tenant.id] += 1

        cfg = get_settings()
        run = AuditRun(
            store_id=store.id,
            tenant_id=tenant.id,
            public_token=generate_public_token(),
            trigger=RunTrigger.SCHEDULED.value,
            store_url=store.url,
            store_domain=store.domain,
            status="pending",
            progress_step="queued",
            progress_percent=5,
            partial_results={},
            report_payload={},
            expires_at=reference_now + timedelta(days=cfg.public_audit_token_ttl_days),
            started_at=reference_now,
            created_at=reference_now,
        )
        session.add(run)
        created_runs.append(run)

    if not created_runs:
        if grace_dirty:
            await session.commit()
        return []

    await session.commit()

    enqueued_ids: list[uuid.UUID] = []
    for run in created_runs:
        await kick(run.id)
        enqueued_ids.append(run.id)

    logger.info(
        "scheduled_audits_enqueued",
        count=len(enqueued_ids),
        min_interval_exclusive=min_interval_exclusive,
        max_interval_inclusive=max_interval_inclusive,
    )
    return enqueued_ids


async def execute_run_by_id(
    *,
    run_id: uuid.UUID,
    session_factory: async_sessionmaker[AsyncSession],
    pipeline: AuditPipeline,
    store_lock: StoreExecutionLock | None = None,
) -> dict[str, Any]:
    """Execute a queued `AuditRun` idempotently with per-`store_id` distributed Redis locking."""
    active_lock = store_lock or _default_store_lock

    async with session_factory() as session:
        run = (
            await session.execute(select(AuditRun).where(AuditRun.id == run_id))
        ).scalar_one_or_none()
        if run is None:
            logger.warning("worker_run_not_found", run_id=str(run_id))
            return {"run_id": str(run_id), "status": "not_found", "skipped": True}

        if run.status in TERMINAL_RUN_STATUSES:
            logger.info(
                "worker_run_already_completed",
                run_id=str(run_id),
                status=run.status,
            )
            return {"run_id": str(run_id), "status": run.status, "skipped": True}

        store: Store | None = None
        if run.store_id is not None:
            store = (
                await session.execute(select(Store).where(Store.id == run.store_id))
            ).scalar_one_or_none()

        is_public = run.trigger == RunTrigger.PUBLIC_AUDIT.value
        if run.store_id is not None:
            async with active_lock.hold(run.store_id) as acquired:
                if not acquired:
                    logger.info(
                        "worker_store_locked_skipping_concurrent_run",
                        run_id=str(run_id),
                        store_id=str(run.store_id),
                    )
                    return {
                        "run_id": str(run_id),
                        "status": run.status,
                        "skipped": True,
                        "reason": "store_locked",
                    }
                completed = await pipeline.execute_run(
                    session,
                    run,
                    store=store,
                    require_consensus=not is_public,
                    keep_video_always=is_public,
                    session_factory=session_factory,
                )
        else:
            completed = await pipeline.execute_run(
                session,
                run,
                store=store,
                require_consensus=not is_public,
                keep_video_always=is_public,
                session_factory=session_factory,
            )

        return {
            "run_id": str(completed.id),
            "public_token": completed.public_token,
            "status": completed.status,
            "incidents_count": completed.incidents_count,
            "skipped": False,
        }


@broker.task(task_name="scriptsentinel.execute_audit_run")
async def execute_audit_run_task(
    run_id: str,
    context: Annotated[Context, TaskiqDepends()] = TaskiqDepends(),  # noqa: B008
) -> dict[str, Any]:
    """TaskIQ worker entrypoint executing a single public, manual, or scheduled audit run."""
    parsed_id = uuid.UUID(run_id)
    pipeline = ensure_worker_resources(context.state)
    session_factory: async_sessionmaker[AsyncSession] = context.state.db_session_factory
    return await execute_run_by_id(
        run_id=parsed_id,
        session_factory=session_factory,
        pipeline=pipeline,
    )


@broker.task(task_name="scriptsentinel.dispatch_csp_alerts")
async def dispatch_csp_alerts_task(
    store_id: str,
    candidate_specs: list[dict[str, Any]],
    context: Annotated[Context, TaskiqDepends()] = TaskiqDepends(),  # noqa: B008
) -> dict[str, Any]:
    """TaskIQ worker task offloading CSP alert webhook deliveries from HTTP collector requests."""
    from app.services.team_alerts import TeamAlertService, dispatch_csp_alerts_background

    ensure_worker_resources(context.state)
    session_factory: async_sessionmaker[AsyncSession] = context.state.db_session_factory
    alert_service = TeamAlertService(settings=get_settings())
    result = await dispatch_csp_alerts_background(
        store_id=uuid.UUID(store_id),
        candidate_specs=candidate_specs,
        session_factory=session_factory,
        alert_service=alert_service,
    )
    return {
        "store_id": store_id,
        "sent_count": result.sent_count,
        "suppressed_count": result.suppressed_count,
        "failed_count": result.failed_count,
    }


@broker.task(
    task_name="scriptsentinel.schedule_agency_15m",
    schedule=[{"cron": "*/15 * * * *", "schedule_id": "tier_agency_15m"}],
)
async def schedule_agency_15m_checks(
    context: Annotated[Context, TaskiqDepends()],
) -> dict[str, Any]:
    """Periodic 15-minute scheduler tick for Agency-tier stores (`interval <= 15m`)."""
    ensure_worker_resources(context.state)
    session_factory: async_sessionmaker[AsyncSession] = context.state.db_session_factory
    async with session_factory() as session:
        enqueued = await enqueue_due_stores(session, max_interval_inclusive=15)
    return {"tier": "agency_15m", "enqueued_runs": [str(rid) for rid in enqueued]}


@broker.task(
    task_name="scriptsentinel.schedule_professional_1h",
    schedule=[{"cron": "0 * * * *", "schedule_id": "tier_professional_1h"}],
)
async def schedule_professional_1h_checks(
    context: Annotated[Context, TaskiqDepends()],
) -> dict[str, Any]:
    """Periodic 1-hour scheduler tick for Professional-tier stores (`15m < interval <= 60m`)."""
    ensure_worker_resources(context.state)
    session_factory: async_sessionmaker[AsyncSession] = context.state.db_session_factory
    async with session_factory() as session:
        enqueued = await enqueue_due_stores(
            session,
            min_interval_exclusive=15,
            max_interval_inclusive=60,
        )
    return {"tier": "professional_1h", "enqueued_runs": [str(rid) for rid in enqueued]}


@broker.task(
    task_name="scriptsentinel.schedule_starter_6h",
    schedule=[{"cron": "0 */6 * * *", "schedule_id": "tier_starter_6h"}],
)
async def schedule_starter_6h_checks(
    context: Annotated[Context, TaskiqDepends()],
) -> dict[str, Any]:
    """Periodic 6-hour scheduler tick for Starter & Free stores (`interval > 60m`)."""
    ensure_worker_resources(context.state)
    session_factory: async_sessionmaker[AsyncSession] = context.state.db_session_factory
    async with session_factory() as session:
        enqueued = await enqueue_due_stores(
            session,
            min_interval_exclusive=60,
        )
    return {"tier": "starter_6h", "enqueued_runs": [str(rid) for rid in enqueued]}

"""Unit & integration tests for the TaskIQ async worker and 15m/1h/6h periodic scheduler."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from taskiq_redis import RedisAsyncResultBackend, RedisStreamBroker

from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun, PlanTier, RunTrigger, Store, SubscriptionStatus, Tenant
from app.scanner.models import ScanStatus, StoreAuditResult, ViewportProfile
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.notifications import NotificationService
from app.services.storage import S3StorageClient
from app.services.visual_diff import VisualComparator
from app.worker.broker import build_broker
from app.worker.scheduler import scheduler
from app.worker.tasks import (
    StoreExecutionLock,
    enqueue_due_stores,
    execute_audit_run_task,
    execute_run_by_id,
)
from tests.test_storage import FakeBotoS3Client


class WorkerStubAuditor:
    """Records consensus/video flags passed by the worker pipeline."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def audit_store(
        self,
        store_url: str,
        *,
        viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        require_consensus: bool = False,
        keep_video_always: bool = False,
        **kwargs: Any,
    ) -> StoreAuditResult:
        self.calls.append(
            {
                "store_url": store_url,
                "require_consensus": require_consensus,
                "keep_video_always": keep_video_always,
            }
        )
        return StoreAuditResult(
            store_url=store_url,
            store_domain="scheduled-shop.com",
            status=ScanStatus.HEALTHY,
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            duration_ms=920,
            consensus_retested=False,
            consensus_confirmed=False,
        )


def test_production_build_broker_uses_redis_streams_and_result_backend() -> None:
    prod_broker = build_broker(
        Settings(
            environment="production",
            secret_key="production-worker-broker-test-secret-key-32chars",
            taskiq_in_memory=False,
            redis_url="redis://localhost:6379/0",
        )
    )
    assert isinstance(prod_broker, RedisStreamBroker)
    assert isinstance(prod_broker.result_backend, RedisAsyncResultBackend)


async def test_scheduler_registers_all_three_tier_cron_cadences() -> None:
    source = scheduler.sources[0]
    await source.startup()
    schedules = await source.get_schedules()
    by_id = {s.schedule_id: s for s in schedules}

    assert "tier_agency_15m" in by_id
    assert by_id["tier_agency_15m"].cron == "*/15 * * * *"
    assert by_id["tier_agency_15m"].task_name == "scriptsentinel.schedule_agency_15m"

    assert "tier_professional_1h" in by_id
    assert by_id["tier_professional_1h"].cron == "0 * * * *"
    assert by_id["tier_professional_1h"].task_name == "scriptsentinel.schedule_professional_1h"

    assert "tier_starter_6h" in by_id
    assert by_id["tier_starter_6h"].cron == "0 */6 * * *"
    assert by_id["tier_starter_6h"].task_name == "scriptsentinel.schedule_starter_6h"


async def test_enqueue_due_stores_respects_15m_1h_6h_buckets_and_in_flight_locks(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "scheduler_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )

    now = datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)

    async with session_factory() as session:
        t_agency = Tenant(
            name="Agency",
            email="a@agency.test",
            api_key_hash="1" * 64,
            api_key_prefix="ss_live_1",
            plan=PlanTier.AGENCY.value,
            max_stores=25,
            check_interval_minutes=15,
            subscription_status=SubscriptionStatus.ACTIVE.value,
        )
        t_pro = Tenant(
            name="Pro",
            email="p@pro.test",
            api_key_hash="2" * 64,
            api_key_prefix="ss_live_2",
            plan=PlanTier.PROFESSIONAL.value,
            max_stores=5,
            check_interval_minutes=60,
            subscription_status=SubscriptionStatus.ACTIVE.value,
        )
        t_starter = Tenant(
            name="Starter",
            email="s@starter.test",
            api_key_hash="3" * 64,
            api_key_prefix="ss_live_3",
            plan=PlanTier.STARTER.value,
            max_stores=1,
            check_interval_minutes=360,
            subscription_status=SubscriptionStatus.ACTIVE.value,
        )
        session.add_all([t_agency, t_pro, t_starter])
        await session.flush()

        s_agency_due = Store(
            tenant_id=t_agency.id,
            name="Agency Due",
            url="https://agency-due.com/",
            domain="agency-due.com",
            check_interval_minutes=15,
            last_checked_at=now - timedelta(minutes=16),
        )
        s_agency_fresh = Store(
            tenant_id=t_agency.id,
            name="Agency Fresh",
            url="https://agency-fresh.com/",
            domain="agency-fresh.com",
            check_interval_minutes=15,
            last_checked_at=now - timedelta(minutes=5),
        )
        s_pro_due = Store(
            tenant_id=t_pro.id,
            name="Pro Due",
            url="https://pro-due.com/",
            domain="pro-due.com",
            check_interval_minutes=60,
            last_checked_at=now - timedelta(minutes=61),
        )
        s_starter_never_checked = Store(
            tenant_id=t_starter.id,
            name="Starter First Check",
            url="https://starter-first.com/",
            domain="starter-first.com",
            check_interval_minutes=360,
            last_checked_at=None,
        )
        session.add_all([s_agency_due, s_agency_fresh, s_pro_due, s_starter_never_checked])
        await session.commit()

        kicked_ids: list[uuid.UUID] = []

        async def _capture_kick(run_id: uuid.UUID) -> None:
            kicked_ids.append(run_id)

        # 1. Agency 15m tick -> only `s_agency_due`
        enq_15m = await enqueue_due_stores(
            session,
            now=now,
            max_interval_inclusive=15,
            enqueue_fn=_capture_kick,
        )
        assert len(enq_15m) == 1

        # Re-running 15m tick immediately skips `s_agency_due` because a pending run is in flight!
        enq_15m_dup = await enqueue_due_stores(
            session,
            now=now,
            max_interval_inclusive=15,
            enqueue_fn=_capture_kick,
        )
        assert enq_15m_dup == []

        # 2. Professional 1h tick -> only `s_pro_due`
        enq_1h = await enqueue_due_stores(
            session,
            now=now,
            min_interval_exclusive=15,
            max_interval_inclusive=60,
            enqueue_fn=_capture_kick,
        )
        assert len(enq_1h) == 1

        # 3. Starter 6h tick -> only `s_starter_never_checked`
        enq_6h = await enqueue_due_stores(
            session,
            now=now,
            min_interval_exclusive=60,
            enqueue_fn=_capture_kick,
        )
        assert len(enq_6h) == 1
        assert len(kicked_ids) == 3

        runs = (await session.execute(select(AuditRun))).scalars().all()
        domains_scheduled = {r.store_domain for r in runs}
        assert domains_scheduled == {"agency-due.com", "pro-due.com", "starter-first.com"}
        assert all(r.trigger == RunTrigger.SCHEDULED.value for r in runs)

    await engine.dispose()


async def test_worker_executes_scheduled_run_with_consensus_and_idempotency(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "worker_exec.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )

    settings = Settings(
        environment="test",
        taskiq_in_memory=True,
        s3_bucket_name="worker-test",
        s3_public_url="https://cdn.test/worker-test",
    )
    stub_auditor = WorkerStubAuditor()
    storage = S3StorageClient(settings=settings, boto_client=FakeBotoS3Client())

    async def _readiness_stub(store_url: str) -> dict[str, str]:
        return {"store_url": store_url, "status": "test"}

    pipeline = AuditPipeline(
        auditor=stub_auditor,  # type: ignore[arg-type]
        storage=storage,
        visual_comparator=VisualComparator(threshold=0.92),
        ai_diagnostics=AIDiagnosticsService(settings=settings),
        notification_service=NotificationService(settings=settings),
        ai_readiness_scanner=_readiness_stub,
    )

    now = datetime.now(UTC)
    async with session_factory() as session:
        tenant = Tenant(
            name="Worker Tenant",
            email="ops@scheduled-shop.com",
            api_key_hash="9" * 64,
            api_key_prefix="ss_live_9",
            plan=PlanTier.STARTER.value,
            max_stores=1,
            check_interval_minutes=360,
        )
        session.add(tenant)
        await session.flush()

        store = Store(
            tenant_id=tenant.id,
            name="Scheduled Shop",
            url="https://scheduled-shop.com/",
            domain="scheduled-shop.com",
            check_interval_minutes=360,
        )
        session.add(store)
        await session.flush()

        run = AuditRun(
            store_id=store.id,
            tenant_id=tenant.id,
            public_token="tok_worker_run_1",
            trigger=RunTrigger.SCHEDULED.value,
            store_url=store.url,
            store_domain=store.domain,
            status="pending",
            report_payload={},
            started_at=now,
            created_at=now,
        )
        session.add(run)
        await session.commit()
        run_id = run.id

    # Inject test DB session factory and pipeline onto TaskIQ InMemoryBroker state and kick task!
    execute_audit_run_task.broker.state.db_session_factory = session_factory
    execute_audit_run_task.broker.state.audit_pipeline = pipeline

    task = await execute_audit_run_task.kiq(str(run_id))
    task_result = await task.wait_result(timeout=10)
    assert task_result.is_err is False
    assert task_result.return_value["status"] == "healthy"
    assert task_result.return_value["skipped"] is False
    async with session_factory() as session:
        persisted_run = await session.get(AuditRun, run_id)
        assert persisted_run is not None
        assert persisted_run.ai_readiness_json == {
            "store_url": "https://scheduled-shop.com/",
            "status": "test",
        }

    # Scheduled runs MUST require anti-false-positive consensus and delete healthy videos
    assert len(stub_auditor.calls) == 1
    assert stub_auditor.calls[0]["require_consensus"] is True
    assert stub_auditor.calls[0]["keep_video_always"] is False

    # Re-executing the same completed run_id is skipped idempotently without re-launching Chromium
    dup = await execute_run_by_id(
        run_id=run_id,
        session_factory=session_factory,
        pipeline=pipeline,
    )
    assert dup["skipped"] is True
    assert len(stub_auditor.calls) == 1

    await engine.dispose()


async def test_store_execution_lock_prevents_concurrent_runs_via_redis_set_nx() -> None:
    class FakeRedisLockBackend:
        def __init__(self) -> None:
            self.kv: dict[str, str] = {}

        async def set(
            self, key: str, value: str, *, nx: bool = False, ex: int | None = None
        ) -> bool:
            assert ex is not None and ex > 0
            if nx and key in self.kv:
                return False
            self.kv[key] = value
            return True

        async def eval(self, _script: str, _numkeys: int, key: str, token: str) -> int:
            if self.kv.get(key) == token:
                del self.kv[key]
                return 1
            return 0

    fake_redis = FakeRedisLockBackend()
    lock = StoreExecutionLock(redis_client=fake_redis)
    store_id = uuid.uuid4()
    expected_key = f"lock:store:{store_id}"

    async with lock.hold(store_id) as first_acquired:
        assert first_acquired is True
        assert fake_redis.kv.get(expected_key) == "1"
        async with lock.hold(store_id) as second_acquired:
            assert second_acquired is False

    # After exiting the `finally` block, lock is released cleanly and can be acquired again
    assert expected_key not in fake_redis.kv
    async with lock.hold(store_id) as third_acquired:
        assert third_acquired is True
        assert fake_redis.kv.get(expected_key) == "1"

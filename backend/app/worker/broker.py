"""TaskIQ Redis Streams broker and Playwright/DB worker lifecycle hooks.

Matches `Dockerfile.worker` entrypoint:
`taskiq worker app.worker.broker:broker app.worker.tasks`
"""

from __future__ import annotations

import os

import sentry_sdk
import structlog
from taskiq import AsyncBroker, InMemoryBroker, SimpleRetryMiddleware, TaskiqEvents, TaskiqState
from taskiq_redis import RedisAsyncResultBackend, RedisStreamBroker

from app.config import Settings, get_settings
from app.db.session import DatabaseManager
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.notifications import NotificationService
from app.services.security_diff import SecurityDiffEngine
from app.services.storage import S3StorageClient
from app.services.visual_diff import VisualComparator

logger = structlog.get_logger(__name__)


def build_broker(settings: Settings | None = None) -> AsyncBroker:
    """Create the TaskIQ broker (Redis Streams in dev/prod, InMemoryBroker in test mode)."""
    cfg = settings or get_settings()
    use_in_memory = (
        cfg.environment == "test"
        or cfg.taskiq_in_memory
        or (
            settings is None
            and os.environ.get("TASKIQ_IN_MEMORY", "").lower() in {"1", "true", "yes"}
        )
    )

    if use_in_memory:
        return InMemoryBroker(await_inplace=True)

    result_backend: RedisAsyncResultBackend[object] = RedisAsyncResultBackend(
        redis_url=cfg.redis_url,
        result_ex_time=3600,
        prefix_str="scriptsentinel:results",
        protocol=2,
    )
    stream_broker = RedisStreamBroker(
        url=cfg.redis_url,
        queue_name="scriptsentinel:tasks",
        consumer_group_name="scriptsentinel-workers",
        unacknowledged_lock_timeout=180.0,
        protocol=2,
    )
    return stream_broker.with_result_backend(result_backend).with_middlewares(
        SimpleRetryMiddleware(default_retry_count=2)
    )


broker: AsyncBroker = build_broker()


def ensure_worker_resources(state: TaskiqState, settings: Settings | None = None) -> AuditPipeline:
    """Lazily initialize and cache DB, 50-run Chromium pool, storage, alerts, and pipeline on worker state."""
    existing_pipeline: AuditPipeline | None = getattr(state, "audit_pipeline", None)
    if existing_pipeline is not None:
        return existing_pipeline

    cfg = settings or get_settings()
    db_manager: DatabaseManager | None = getattr(state, "db_manager", None)
    if db_manager is None:
        db_manager = DatabaseManager(cfg.database_url)
        state.db_manager = db_manager
        state.db_session_factory = db_manager.session_factory

    browser_manager: BrowserManager | None = getattr(state, "browser_manager", None)
    if browser_manager is None:
        browser_manager = BrowserManager(
            headless=cfg.playwright_headless,
            recycle_after_runs=cfg.browser_recycle_after_runs,
            max_concurrent_contexts=cfg.max_concurrent_browser_contexts,
        )
        state.browser_manager = browser_manager

    ssrf_guard = SSRFGuard(dns_timeout_seconds=cfg.ssrf_dns_timeout_seconds)
    storage = S3StorageClient(settings=cfg)
    auditor = StoreAuditor(
        settings=cfg,
        browser_manager=browser_manager,
        ssrf_guard=ssrf_guard,
    )
    notifications = NotificationService(settings=cfg, ssrf_guard=ssrf_guard)
    pipeline = AuditPipeline(
        auditor=auditor,
        storage=storage,
        visual_comparator=VisualComparator(threshold=cfg.ssim_anomaly_threshold),
        security_diff_engine=SecurityDiffEngine(),
        ai_diagnostics=AIDiagnosticsService(settings=cfg),
        notification_service=notifications,
    )
    state.audit_pipeline = pipeline
    return pipeline


@broker.on_event(TaskiqEvents.WORKER_STARTUP)
async def _on_worker_startup(state: TaskiqState) -> None:
    cfg = get_settings()
    if cfg.sentry_dsn and cfg.sentry_dsn.strip():
        sentry_sdk.init(
            dsn=cfg.sentry_dsn.strip(),
            environment=cfg.environment,
            traces_sample_rate=0.1,
        )
    ensure_worker_resources(state, cfg)
    logger.info(
        "scriptsentinel_worker_started",
        environment=cfg.environment,
        recycle_after_runs=cfg.browser_recycle_after_runs,
    )


@broker.on_event(TaskiqEvents.WORKER_SHUTDOWN)
async def _on_worker_shutdown(state: TaskiqState) -> None:
    browser_manager: BrowserManager | None = getattr(state, "browser_manager", None)
    if browser_manager is not None:
        await browser_manager.close()

    db_manager: DatabaseManager | None = getattr(state, "db_manager", None)
    if db_manager is not None:
        await db_manager.close()

    logger.info("scriptsentinel_worker_stopped")

"""FastAPI application factory and lifespan lifecycle for ScriptSentinel."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import sentry_sdk
import structlog
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import update
from sqlalchemy.exc import OperationalError

from app.api.routes.artifacts import router as artifacts_router
from app.api.routes.auth import router as auth_router
from app.api.routes.billing import router as billing_router
from app.api.routes.csp import router as csp_router
from app.api.routes.csp_collector import router as csp_collector_router
from app.api.routes.health import router as health_router
from app.api.routes.public_audit import router as public_audit_router
from app.api.routes.stores import router as stores_router
from app.api.routes.team import router as team_router
from app.api.routes.tenants import router as tenants_router
from app.config import Settings, get_settings
from app.db.models import AuditRun
from app.db.session import get_db_manager, reset_db_manager
from app.scanner.audit_store import BrowserManager
from app.scanner.models import ScanStatus
from app.scanner.ssrf_guard import SSRFBlockedError
from app.services.storage import S3StorageClient
from app.services.trial_guard import FreeTrialExhaustedError
from app.worker.broker import broker as taskiq_broker

if sys.platform == "win32":
    # Playwright requires ProactorEventLoop on Windows for Chromium subprocess IPC.
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

logger = structlog.get_logger(__name__)


def init_sentry_if_configured(cfg: Settings) -> None:
    """Initialize Sentry error telemetry only when `SENTRY_DSN` is explicitly provided."""
    dsn = (cfg.sentry_dsn or "").strip()
    if not dsn:
        return
    sentry_sdk.init(
        dsn=dsn,
        environment=cfg.environment,
        traces_sample_rate=0.1,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the ScriptSentinel FastAPI application."""
    cfg = settings or get_settings()
    cfg.ensure_production_security()
    init_sentry_if_configured(cfg)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        db_manager = get_db_manager(cfg)
        application.state.db_manager = db_manager
        application.state.db_session_factory = db_manager.session_factory
        application.state.storage_client = S3StorageClient(settings=cfg)
        # BrowserManager starts Chromium lazily on first audit call; ensure clean close on shutdown.
        application.state.browser_manager = BrowserManager(
            headless=cfg.playwright_headless,
            recycle_after_runs=cfg.browser_recycle_after_runs,
            max_concurrent_contexts=cfg.max_concurrent_browser_contexts,
        )
        if cfg.taskiq_enabled and not taskiq_broker.is_worker_process:
            await taskiq_broker.startup()
        elif not cfg.taskiq_enabled and cfg.environment != "test":
            # Reap orphaned in-process BackgroundTasks runs left behind by a prior server restart
            try:
                now = datetime.now(UTC)
                async with db_manager.session_factory() as cleanup_session:
                    res = await cleanup_session.execute(
                        update(AuditRun)
                        .where(AuditRun.status.in_(["pending", "running"]))
                        .values(
                            status=ScanStatus.ERROR.value,
                            progress_step="failed",
                            progress_percent=100,
                            error_message="Audit interrompu par un redémarrage du serveur API.",
                            finished_at=now,
                        )
                    )
                    reaped = int(getattr(res, "rowcount", 0) or 0)
                    if reaped:
                        await cleanup_session.commit()
                        logger.info("orphaned_in_flight_runs_reaped", count=reaped)
            except OperationalError:
                pass
        logger.info("scriptsentinel_api_started", environment=cfg.environment)
        try:
            yield
        finally:
            if cfg.taskiq_enabled and not taskiq_broker.is_worker_process:
                await taskiq_broker.shutdown()
            browser_manager: BrowserManager | None = getattr(
                application.state, "browser_manager", None
            )
            if browser_manager is not None:
                await browser_manager.close()
            await db_manager.close()
            reset_db_manager()
            logger.info("scriptsentinel_api_stopped")

    application = FastAPI(
        title="ScriptSentinel API",
        version="0.3.0",
        description=(
            "Zero-footprint synthetic Shopify monitoring SaaS: Checkout Hijacking detection, "
            "March 1, 2027 Script Tags audit, SHA-256 integrity diff, and SSIM visual checks."
        ),
        lifespan=lifespan,
    )
    application.state.settings = cfg
    if settings is not None:
        application.dependency_overrides[get_settings] = lambda: cfg

    dev_origin_regex = (
        r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
        if cfg.environment == "development"
        else None
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_origin_regex=dev_origin_regex,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.exception_handler(SSRFBlockedError)
    async def ssrf_blocked_handler(request: Request, exc: SSRFBlockedError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": "ssrf_blocked",
                "reason": exc.reason,
                "url": exc.url,
                "detail": str(exc),
            },
        )

    @application.exception_handler(FreeTrialExhaustedError)
    async def free_trial_exhausted_handler(
        request: Request, exc: FreeTrialExhaustedError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            content={
                "error": "free_trial_exhausted",
                "detail": str(exc),
                "existing_public_token": exc.existing_public_token,
                "existing_store_domain": exc.existing_store_domain,
                "existing_report_url": exc.existing_report_url,
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "unhandled_api_error",
            path=str(request.url.path),
            error_type=type(exc).__name__,
            error=str(exc),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "detail": (
                    f"Erreur interne du serveur API ({type(exc).__name__})."
                    if cfg.environment != "development"
                    else f"Erreur interne API ({type(exc).__name__}): {exc}"
                ),
            },
        )

    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(artifacts_router)
    application.include_router(public_audit_router)
    application.include_router(tenants_router)
    application.include_router(team_router)
    application.include_router(stores_router)
    application.include_router(csp_router)
    application.include_router(csp_collector_router)
    application.include_router(billing_router)

    return application


app = create_app()

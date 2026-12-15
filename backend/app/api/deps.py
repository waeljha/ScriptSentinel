"""FastAPI dependency injection providers for DB, authentication, SSRF, storage, and pipeline."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.security import hash_api_key
from app.config import Settings, get_settings
from app.db.models import Tenant
from app.db.session import get_db_session
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.billing import BillingService
from app.services.notifications import NotificationService
from app.services.public_audit_guard import PublicAuditGuard
from app.services.security_diff import SecurityDiffEngine
from app.services.storage import S3StorageClient
from app.services.visual_diff import VisualComparator


async def db_session_dep() -> AsyncIterator[AsyncSession]:
    """Yield an async database session."""
    async for session in get_db_session():
        yield session


def get_ssrf_guard(settings: Annotated[Settings, Depends(get_settings)]) -> SSRFGuard:
    """Return an SSRFGuard configured from application settings."""
    return SSRFGuard(dns_timeout_seconds=settings.ssrf_dns_timeout_seconds)


def get_storage_client(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> S3StorageClient:
    """Return the shared S3StorageClient from app.state (or create one lazily)."""
    client: S3StorageClient | None = getattr(request.app.state, "storage_client", None)
    if client is None:
        client = S3StorageClient(settings=settings)
        request.app.state.storage_client = client
    return client


def get_ai_diagnostics(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AIDiagnosticsService:
    """Return the event-driven AI diagnostic service."""
    return AIDiagnosticsService(settings=settings)


def get_visual_comparator(
    settings: Annotated[Settings, Depends(get_settings)],
) -> VisualComparator:
    """Return the local SSIM comparator."""
    return VisualComparator(threshold=settings.ssim_anomaly_threshold)


def get_notification_service(
    settings: Annotated[Settings, Depends(get_settings)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
) -> NotificationService:
    """Return the event-driven Email (Resend) & Slack notification service."""
    return NotificationService(settings=settings, ssrf_guard=ssrf_guard)


def get_billing_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> BillingService:
    """Return the Stripe subscription billing service."""
    return BillingService(settings=settings)


def get_public_audit_guard(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> PublicAuditGuard:
    """Return the shared PublicAuditGuard (rate-limit, 15m dedup, Turnstile) on app.state."""
    guard: PublicAuditGuard | None = getattr(request.app.state, "public_audit_guard", None)
    if guard is None:
        guard = PublicAuditGuard(settings=settings)
        request.app.state.public_audit_guard = guard
    return guard


def get_store_auditor(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
) -> StoreAuditor:
    """Return a StoreAuditor backed by the shared BrowserManager on app.state."""
    browser_manager: BrowserManager | None = getattr(request.app.state, "browser_manager", None)
    if browser_manager is None:
        browser_manager = BrowserManager(
            headless=settings.playwright_headless,
            recycle_after_runs=settings.browser_recycle_after_runs,
            max_concurrent_contexts=settings.max_concurrent_browser_contexts,
        )
        request.app.state.browser_manager = browser_manager
    return StoreAuditor(
        settings=settings,
        browser_manager=browser_manager,
        ssrf_guard=ssrf_guard,
    )


def get_audit_pipeline(
    auditor: Annotated[StoreAuditor, Depends(get_store_auditor)],
    storage: Annotated[S3StorageClient, Depends(get_storage_client)],
    visual_comparator: Annotated[VisualComparator, Depends(get_visual_comparator)],
    ai_diagnostics: Annotated[AIDiagnosticsService, Depends(get_ai_diagnostics)],
    notifications: Annotated[NotificationService, Depends(get_notification_service)],
) -> AuditPipeline:
    """Assemble the complete AuditPipeline with notifications enabled."""
    return AuditPipeline(
        auditor=auditor,
        storage=storage,
        visual_comparator=visual_comparator,
        security_diff_engine=SecurityDiffEngine(),
        ai_diagnostics=ai_diagnostics,
        notification_service=notifications,
    )


async def get_current_tenant(
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Tenant:
    """Authenticate tenant via `X-API-Key` header using SHA-256 digest lookup."""
    if not x_api_key or not x_api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )

    key_hash = hash_api_key(x_api_key.strip())
    stmt = select(Tenant).where(Tenant.api_key_hash == key_hash, Tenant.is_active.is_(True))
    tenant = (await session.execute(stmt)).scalar_one_or_none()
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive API key.",
        )
    return tenant


async def get_optional_tenant(
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Tenant | None:
    """Return the authenticated Tenant when `X-API-Key` is provided, or `None` for anonymous callers."""
    if not x_api_key or not x_api_key.strip():
        return None
    return await get_current_tenant(session=session, x_api_key=x_api_key)

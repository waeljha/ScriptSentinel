"""FastAPI dependency injection providers for DB, authentication, SSRF, storage, and pipeline."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.security import hash_api_key, hash_token
from app.config import Settings, get_settings
from app.db.auth_models import ApiKey, ApiKeyScope, User, UserSession
from app.db.models import Tenant
from app.db.session import get_db_session
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.billing import BillingService
from app.services.csp_collector import CspCollectorRateLimiter
from app.services.notifications import NotificationService
from app.services.public_audit_guard import PublicAuditGuard
from app.services.security_diff import SecurityDiffEngine
from app.services.storage import S3StorageClient
from app.services.team_alerts import TeamAlertService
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


def get_team_alert_service(
    settings: Annotated[Settings, Depends(get_settings)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
) -> TeamAlertService:
    """Return the anti-noise CSP team alert service (Slack, Teams, Generic Webhook)."""
    return TeamAlertService(settings=settings, ssrf_guard=ssrf_guard)


def get_csp_rate_limiter(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> CspCollectorRateLimiter:
    """Return the shared CSP collector rate limiter on app.state."""
    limiter: CspCollectorRateLimiter | None = getattr(
        request.app.state, "csp_rate_limiter", None
    )
    if limiter is None:
        limiter = CspCollectorRateLimiter(settings=settings)
        request.app.state.csp_rate_limiter = limiter
    return limiter


def get_billing_service(
    settings: Annotated[Settings, Depends(get_settings)],
    notifications: Annotated[NotificationService, Depends(get_notification_service)],
) -> BillingService:
    """Return the Stripe subscription billing service with Resend welcome emails."""
    return BillingService(settings=settings, notification_service=notifications)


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


SESSION_COOKIE_NAME = "ss_session"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_ci_pr_check_route(request: Request) -> bool:
    """Allow `ci:pr_check`-scoped tokens exclusively on the CSP PR check endpoint."""
    path = request.url.path.rstrip("/")
    return request.method.upper() == "POST" and path.endswith("/csp/pr-check")


async def _authenticate_api_key(
    request: Request,
    session: AsyncSession,
    raw_api_key: str,
) -> Tenant:
    key_hash = hash_api_key(raw_api_key.strip())

    # 1. Check scoped `api_keys` table first
    api_key_row = (
        await session.execute(
            select(ApiKey).where(
                ApiKey.key_hash == key_hash,
                ApiKey.is_active.is_(True),
                ApiKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if api_key_row is not None:
        scopes = list(api_key_row.scopes or [])
        has_full = ApiKeyScope.FULL.value in scopes
        if not has_full:
            if ApiKeyScope.CI_PR_CHECK.value in scopes and _is_ci_pr_check_route(request):
                pass
            else:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cette clé API est restreinte au scope 'ci:pr_check'.",
                )
        tenant = (
            await session.execute(
                select(Tenant).where(
                    Tenant.id == api_key_row.tenant_id,
                    Tenant.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or inactive API key.",
            )
        api_key_row.last_used_at = datetime.now(UTC)
        request.state.api_key_scopes = scopes
        request.state.current_user = None
        request.state.current_session = None
        return tenant

    # 2. Backward compatibility for legacy tenants created without an `api_keys` row
    stmt = select(Tenant).where(Tenant.api_key_hash == key_hash, Tenant.is_active.is_(True))
    tenant = (await session.execute(stmt)).scalar_one_or_none()
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive API key.",
        )
    request.state.api_key_scopes = [ApiKeyScope.FULL.value]
    request.state.current_user = None
    request.state.current_session = None
    return tenant


async def _authenticate_session_cookie(
    request: Request,
    session: AsyncSession,
) -> Tenant | None:
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_cookie or not raw_cookie.strip():
        return None

    token_hash = hash_token(raw_cookie)
    now = datetime.now(UTC)
    user_session = (
        await session.execute(
            select(UserSession).where(
                UserSession.token_hash == token_hash,
                UserSession.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if user_session is None or _ensure_utc(user_session.expires_at) <= now:
        return None

    user = (
        await session.execute(
            select(User).where(
                User.id == user_session.user_id,
                User.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if user is None:
        return None

    tenant = (
        await session.execute(
            select(Tenant).where(
                Tenant.id == user_session.tenant_id,
                Tenant.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if tenant is None:
        return None

    request.state.current_user = user
    request.state.current_session = user_session
    request.state.api_key_scopes = [ApiKeyScope.FULL.value]
    return tenant


async def get_current_tenant(
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Tenant:
    """Authenticate tenant via `X-API-Key` header OR revocable `HttpOnly` session cookie."""
    if x_api_key and x_api_key.strip():
        return await _authenticate_api_key(request, session, x_api_key)

    cookie_tenant = await _authenticate_session_cookie(request, session)
    if cookie_tenant is not None:
        return cookie_tenant

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentification requise (session ou clé API).",
    )


async def get_optional_tenant(
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Tenant | None:
    """Return the authenticated Tenant via `X-API-Key` or session cookie, or `None` if anonymous."""
    if x_api_key and x_api_key.strip():
        return await _authenticate_api_key(request, session, x_api_key)
    return await _authenticate_session_cookie(request, session)

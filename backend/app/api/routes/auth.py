"""Cookie-session authentication, account recovery (magic link), and session endpoints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import encrypt_optional_webhook, mask_optional_webhook
from app.api.deps import (
    SESSION_COOKIE_NAME,
    db_session_dep,
    get_current_tenant,
    get_notification_service,
    get_public_audit_guard,
    get_ssrf_guard,
)
from app.api.schemas import (
    AuthLoginRequest,
    AuthLogoutResponse,
    AuthMagicLinkRequest,
    AuthMagicLinkResponse,
    AuthMagicLinkVerifyRequest,
    AuthRegisterRequest,
    AuthSessionResponse,
    TenantResponse,
    UserProfileResponse,
)
from app.api.security import (
    generate_api_key,
    generate_magic_link_token,
    generate_session_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.config import Settings, get_settings
from app.db.auth_models import ApiKey, ApiKeyScope, User, UserRole, UserSession
from app.db.models import PLAN_DEFAULT_INTERVAL_MINUTES, PLAN_LIMITS, PlanTier, Tenant
from app.scanner.ssrf_guard import SSRFGuard
from app.services.notifications import NotificationService
from app.services.public_audit_guard import PublicAuditGuard, extract_client_ip

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

MAGIC_LINK_TTL_MINUTES = 15


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _serialize_tenant(tenant: Tenant, settings: Settings) -> TenantResponse:
    return TenantResponse.model_validate(tenant).model_copy(
        update={
            "resend_enabled": bool(settings.resend_api_key),
            "slack_webhook_url": mask_optional_webhook(
                tenant.slack_webhook_url, secret_key=settings.secret_key
            ),
        }
    )


def _set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    is_secure = (
        settings.environment.strip().lower() == "production"
        or settings.frontend_url.strip().lower().startswith("https://")
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=settings.jwt_expire_minutes * 60,
        httponly=True,
        secure=is_secure,
        samesite="lax",
        path="/",
    )


async def _create_user_session(
    session: AsyncSession,
    *,
    user: User,
    request: Request,
    response: Response,
    settings: Settings,
) -> UserSession:
    now = datetime.now(UTC)
    raw_token, token_hash = generate_session_token()
    expires_at = now + timedelta(minutes=settings.jwt_expire_minutes)
    user_session = UserSession(
        user_id=user.id,
        tenant_id=user.tenant_id,
        token_hash=token_hash,
        ip_address=extract_client_ip(request, settings=settings)[:64],
        user_agent=(request.headers.get("user-agent") or "")[:255] or None,
        expires_at=expires_at,
        created_at=now,
    )
    user.last_login_at = now
    user.updated_at = now
    session.add(user_session)
    _set_session_cookie(response, raw_token, settings)
    return user_session


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_account(
    payload: AuthRegisterRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    """Create Tenant + owner User, issue an HttpOnly session cookie, and confirm session."""
    client_ip = extract_client_ip(request, settings=settings)
    await audit_guard.enforce_tenant_registration_rate_limit(client_ip=client_ip)
    await audit_guard.verify_turnstile(
        turnstile_token=payload.turnstile_token,
        client_ip=client_ip,
    )

    normalized_email = payload.email.strip().lower()
    existing_user = (
        await session.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    existing_tenant = (
        await session.execute(select(Tenant).where(Tenant.email == normalized_email))
    ).scalar_one_or_none()
    if existing_user is not None or existing_tenant is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Impossible de créer ce compte avec les informations fournies. "
                "Si vous possédez déjà un compte, connectez-vous ou demandez un lien magique."
            ),
        )

    encrypted_slack: str | None = None
    if payload.slack_webhook_url:
        validated_slack = (
            await ssrf_guard.validate_url(payload.slack_webhook_url)
        ).normalized_url
        encrypted_slack = encrypt_optional_webhook(
            validated_slack, secret_key=settings.secret_key
        )

    initial_plan = PlanTier.FREE
    max_stores, _ = PLAN_LIMITS[initial_plan]
    default_interval = PLAN_DEFAULT_INTERVAL_MINUTES[initial_plan]
    _, key_prefix, key_hash = generate_api_key()

    tenant = Tenant(
        name=payload.name.strip(),
        email=normalized_email,
        api_key_hash=key_hash,
        api_key_prefix=key_prefix,
        plan=initial_plan.value,
        max_stores=max_stores,
        check_interval_minutes=default_interval,
        alert_email=(payload.alert_email or normalized_email).strip().lower(),
        slack_webhook_url=encrypted_slack,
    )
    session.add(tenant)
    await session.flush()

    session.add(
        ApiKey(
            tenant_id=tenant.id,
            name="Clé principale",
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=[ApiKeyScope.FULL.value],
            is_active=True,
        )
    )

    user = User(
        tenant_id=tenant.id,
        email=normalized_email,
        name=payload.name.strip(),
        password_hash=hash_password(payload.password),
        role=UserRole.OWNER.value,
        is_active=True,
    )
    session.add(user)
    await session.flush()

    await _create_user_session(
        session,
        user=user,
        request=request,
        response=response,
        settings=settings,
    )
    await session.commit()
    await session.refresh(tenant)
    await session.refresh(user)

    return AuthSessionResponse(
        authenticated=True,
        user=UserProfileResponse.model_validate(user),
        tenant=_serialize_tenant(tenant, settings),
    )


@router.post("/login", response_model=AuthSessionResponse)
async def login_with_password(
    payload: AuthLoginRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    """Authenticate an existing user with email + password and issue an HttpOnly cookie."""
    client_ip = extract_client_ip(request, settings=settings)
    await audit_guard.enforce_auth_rate_limit(scope="login", client_ip=client_ip)

    normalized_email = payload.email.strip().lower()
    user = (
        await session.execute(
            select(User).where(User.email == normalized_email, User.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email ou mot de passe invalide.",
        )

    tenant = (
        await session.execute(
            select(Tenant).where(Tenant.id == user.tenant_id, Tenant.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Compte inactif.",
        )

    await _create_user_session(
        session,
        user=user,
        request=request,
        response=response,
        settings=settings,
    )
    await session.commit()
    await session.refresh(user)
    await session.refresh(tenant)

    return AuthSessionResponse(
        authenticated=True,
        user=UserProfileResponse.model_validate(user),
        tenant=_serialize_tenant(tenant, settings),
    )


@router.post("/magic-link", response_model=AuthMagicLinkResponse)
async def request_magic_link(
    payload: AuthMagicLinkRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    notifications: Annotated[NotificationService, Depends(get_notification_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthMagicLinkResponse:
    """Issue a 15-minute single-use login/recovery link via Resend (or dev logs)."""
    client_ip = extract_client_ip(request, settings=settings)
    await audit_guard.enforce_auth_rate_limit(scope="magic_link", client_ip=client_ip, limit=10)

    normalized_email = payload.email.strip().lower()
    user = (
        await session.execute(
            select(User).where(User.email == normalized_email, User.is_active.is_(True))
        )
    ).scalar_one_or_none()

    # Recovery path for legacy tenants provisioned via POST /api/v1/tenants without a User row
    if user is None:
        legacy_tenant = (
            await session.execute(
                select(Tenant).where(Tenant.email == normalized_email, Tenant.is_active.is_(True))
            )
        ).scalar_one_or_none()
        if legacy_tenant is not None:
            user = User(
                tenant_id=legacy_tenant.id,
                email=normalized_email,
                name=legacy_tenant.name,
                password_hash=None,
                role=UserRole.OWNER.value,
                is_active=True,
            )
            session.add(user)
            await session.flush()

    if user is not None:
        raw_token, token_hash = generate_magic_link_token()
        now = datetime.now(UTC)
        user.magic_link_token_hash = token_hash
        user.magic_link_expires_at = now + timedelta(minutes=MAGIC_LINK_TTL_MINUTES)
        user.updated_at = now
        await session.commit()

        frontend_base = settings.frontend_url.rstrip("/")
        magic_url = f"{frontend_base}/dashboard?magic_token={raw_token}"
        await notifications.send_magic_link_email(
            email=user.email,
            user_name=user.name,
            magic_link_url=magic_url,
            ttl_minutes=MAGIC_LINK_TTL_MINUTES,
        )

    return AuthMagicLinkResponse(
        sent=True,
        detail=(
            "Si un compte correspond à cette adresse, un lien de connexion à usage unique "
            "(valable 15 minutes) vient d'être envoyé."
        ),
    )


@router.post("/magic-link/verify", response_model=AuthSessionResponse)
async def verify_magic_link(
    payload: AuthMagicLinkVerifyRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    """Exchange a valid 15-minute single-use magic link token for an HttpOnly session."""
    client_ip = extract_client_ip(request, settings=settings)
    await audit_guard.enforce_auth_rate_limit(scope="magic_verify", client_ip=client_ip)

    token_hash = hash_token(payload.token)
    now = datetime.now(UTC)
    user = (
        await session.execute(
            select(User).where(
                User.magic_link_token_hash == token_hash,
                User.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if (
        user is None
        or user.magic_link_expires_at is None
        or _ensure_utc(user.magic_link_expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Lien de connexion invalide ou expiré. Demandez un nouveau lien.",
        )

    tenant = (
        await session.execute(
            select(Tenant).where(Tenant.id == user.tenant_id, Tenant.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if tenant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Compte inactif.",
        )

    user.magic_link_token_hash = None
    user.magic_link_expires_at = None
    if payload.new_password:
        user.password_hash = hash_password(payload.new_password)

    await _create_user_session(
        session,
        user=user,
        request=request,
        response=response,
        settings=settings,
    )
    await session.commit()
    await session.refresh(user)
    await session.refresh(tenant)

    return AuthSessionResponse(
        authenticated=True,
        user=UserProfileResponse.model_validate(user),
        tenant=_serialize_tenant(tenant, settings),
    )


@router.post("/logout", response_model=AuthLogoutResponse)
async def logout_session(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> AuthLogoutResponse:
    """Revoke the active HttpOnly session in DB and clear the cookie."""
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_cookie and raw_cookie.strip():
        token_hash = hash_token(raw_cookie)
        user_session = (
            await session.execute(
                select(UserSession).where(
                    UserSession.token_hash == token_hash,
                    UserSession.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if user_session is not None:
            user_session.revoked_at = datetime.now(UTC)
            await session.commit()

    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return AuthLogoutResponse(logged_out=True)


@router.get("/me", response_model=AuthSessionResponse)
async def get_current_session(
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthSessionResponse:
    """Return the authenticated session user and tenant profile."""
    current_user: User | None = getattr(request.state, "current_user", None)
    return AuthSessionResponse(
        authenticated=True,
        user=UserProfileResponse.model_validate(current_user) if current_user else None,
        tenant=_serialize_tenant(tenant, settings),
    )

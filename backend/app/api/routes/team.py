"""Agency white-label branding and team members role management endpoints."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import asc, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import mask_optional_webhook
from app.api.deps import (
    db_session_dep,
    get_current_tenant,
    get_notification_service,
    get_ssrf_guard,
)
from app.api.schemas import (
    TeamMemberInviteRequest,
    TeamMemberInviteResponse,
    TeamMemberUpdateRequest,
    TenantBrandingUpdateRequest,
    TenantResponse,
    UserProfileResponse,
)
from app.api.security import generate_magic_link_token
from app.config import Settings, get_settings
from app.db.auth_models import User, UserRole, UserSession
from app.db.models import Tenant
from app.scanner.ssrf_guard import SSRFGuard
from app.services.notifications import NotificationService

router = APIRouter(prefix="/api/v1/tenants", tags=["team"])

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_INVITE_MAGIC_LINK_TTL_MINUTES = 15


def _serialize_tenant(tenant: Tenant, settings: Settings) -> TenantResponse:
    return TenantResponse.model_validate(tenant).model_copy(
        update={
            "resend_enabled": bool(settings.resend_api_key),
            "slack_webhook_url": mask_optional_webhook(
                tenant.slack_webhook_url, secret_key=settings.secret_key
            ),
        }
    )


def _require_owner_if_session(request: Request) -> User | None:
    """Enforce owner role for cookie-authenticated users (full API keys remain permitted)."""
    current_user: User | None = getattr(request.state, "current_user", None)
    if current_user is not None and current_user.role != UserRole.OWNER.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cette action est réservée au propriétaire (owner) du compte.",
        )
    return current_user


async def _active_owners_count(session: AsyncSession, tenant_id: uuid.UUID) -> int:
    count = (
        await session.execute(
            select(func.count(User.id)).where(
                User.tenant_id == tenant_id,
                User.role == UserRole.OWNER.value,
                User.is_active.is_(True),
            )
        )
    ).scalar_one()
    return int(count or 0)


@router.patch("/branding", response_model=TenantResponse)
async def update_tenant_branding(
    payload: TenantBrandingUpdateRequest,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TenantResponse:
    """Configure agency white-label PDF branding (SSRF-validated HTTPS logo + hex accent color)."""
    _require_owner_if_session(request)

    if payload.brand_logo_url is not None:
        raw_logo = payload.brand_logo_url.strip()
        if not raw_logo:
            tenant.brand_logo_url = None
        else:
            if not raw_logo.lower().startswith("https://"):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="L'URL du logo agence doit utiliser le protocole HTTPS.",
                )
            validated_logo = await ssrf_guard.validate_url(raw_logo)
            if not validated_logo.normalized_url.lower().startswith("https://"):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="L'URL du logo agence doit utiliser le protocole HTTPS.",
                )
            tenant.brand_logo_url = validated_logo.normalized_url

    if payload.brand_accent_color is not None:
        raw_color = payload.brand_accent_color.strip()
        if not raw_color:
            tenant.brand_accent_color = None
        else:
            if not _HEX_COLOR_RE.match(raw_color):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="La couleur d'accent doit être un code hexadécimal valide (ex. #45D6A0).",
                )
            tenant.brand_accent_color = raw_color.lower()

    tenant.updated_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(tenant)
    return _serialize_tenant(tenant, settings)


@router.get("/members", response_model=list[UserProfileResponse])
async def list_team_members(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> list[UserProfileResponse]:
    """List workspace team members and their roles (`owner`, `member`, `viewer`)."""
    users = (
        (
            await session.execute(
                select(User)
                .where(User.tenant_id == tenant.id)
                .order_by(asc(User.created_at))
            )
        )
        .scalars()
        .all()
    )
    return [UserProfileResponse.model_validate(u) for u in users]


@router.post(
    "/members/invite",
    response_model=TeamMemberInviteResponse,
    status_code=status.HTTP_201_CREATED,
)
async def invite_team_member(
    payload: TeamMemberInviteRequest,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    notifications: Annotated[NotificationService, Depends(get_notification_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TeamMemberInviteResponse:
    """Invite a new team member (`member` or `viewer`) and dispatch a 15-minute magic link."""
    _require_owner_if_session(request)

    normalized_email = payload.email.strip().lower()
    existing = (
        await session.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Un utilisateur avec cette adresse email existe déjà.",
        )

    now = datetime.now(UTC)
    raw_token, token_hash = generate_magic_link_token()
    member = User(
        tenant_id=tenant.id,
        email=normalized_email,
        name=payload.name.strip(),
        password_hash=None,
        role=payload.role,
        magic_link_token_hash=token_hash,
        magic_link_expires_at=now + timedelta(minutes=_INVITE_MAGIC_LINK_TTL_MINUTES),
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    session.add(member)
    await session.commit()
    await session.refresh(member)

    frontend_base = settings.frontend_url.rstrip("/")
    magic_url = f"{frontend_base}/dashboard?magic_token={raw_token}"
    await notifications.send_magic_link_email(
        email=member.email,
        user_name=member.name,
        magic_link_url=magic_url,
        ttl_minutes=_INVITE_MAGIC_LINK_TTL_MINUTES,
    )

    preview = (
        magic_url
        if settings.environment != "production" and not settings.resend_api_key
        else None
    )
    return TeamMemberInviteResponse(
        member=UserProfileResponse.model_validate(member),
        magic_link_sent=True,
        magic_link_preview=preview,
    )


@router.patch("/members/{user_id}", response_model=UserProfileResponse)
async def update_team_member(
    user_id: uuid.UUID,
    payload: TeamMemberUpdateRequest,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> UserProfileResponse:
    """Update a team member's role or active status (protects the last active owner)."""
    _require_owner_if_session(request)

    member = (
        await session.execute(
            select(User).where(User.id == user_id, User.tenant_id == tenant.id)
        )
    ).scalar_one_or_none()
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Membre introuvable.",
        )

    is_demoting_owner = (
        member.role == UserRole.OWNER.value
        and member.is_active
        and (
            (payload.role is not None and payload.role != UserRole.OWNER.value)
            or payload.is_active is False
        )
    )
    if is_demoting_owner and await _active_owners_count(session, tenant.id) <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Impossible de rétrograder ou désactiver le dernier propriétaire actif.",
        )

    now = datetime.now(UTC)
    if payload.role is not None:
        member.role = payload.role
    if payload.is_active is not None:
        member.is_active = payload.is_active
        if not payload.is_active:
            await session.execute(
                update(UserSession)
                .where(UserSession.user_id == member.id, UserSession.revoked_at.is_(None))
                .values(revoked_at=now)
            )
    member.updated_at = now
    await session.commit()
    await session.refresh(member)
    return UserProfileResponse.model_validate(member)


@router.delete("/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def deactivate_team_member(
    user_id: uuid.UUID,
    request: Request,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> None:
    """Deactivate a workspace member and immediately revoke all their active sessions."""
    current_user = _require_owner_if_session(request)

    member = (
        await session.execute(
            select(User).where(User.id == user_id, User.tenant_id == tenant.id)
        )
    ).scalar_one_or_none()
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Membre introuvable.",
        )

    if current_user is not None and member.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vous ne pouvez pas désactiver votre propre compte.",
        )

    if (
        member.role == UserRole.OWNER.value
        and member.is_active
        and await _active_owners_count(session, tenant.id) <= 1
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Impossible de désactiver le dernier propriétaire actif.",
        )

    now = datetime.now(UTC)
    member.is_active = False
    member.updated_at = now
    await session.execute(
        update(UserSession)
        .where(UserSession.user_id == member.id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await session.commit()

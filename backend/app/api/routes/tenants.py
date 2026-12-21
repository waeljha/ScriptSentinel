"""Tenant registration, profile, and scoped API key rotation/revocation endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.crypto import encrypt_optional_webhook, mask_optional_webhook
from app.api.deps import (
    db_session_dep,
    get_current_tenant,
    get_public_audit_guard,
    get_ssrf_guard,
)
from app.api.schemas import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyResponse,
    TenantCreateRequest,
    TenantCreateResponse,
    TenantResponse,
)
from app.api.security import CI_API_KEY_PREFIX, generate_api_key
from app.config import Settings, get_settings
from app.db.auth_models import ApiKey, ApiKeyScope
from app.db.models import PLAN_DEFAULT_INTERVAL_MINUTES, PLAN_LIMITS, PlanTier, Tenant
from app.scanner.ssrf_guard import SSRFGuard
from app.services.public_audit_guard import PublicAuditGuard, extract_client_ip

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])


def _serialize_tenant(tenant: Tenant, settings: Settings) -> TenantResponse:
    return TenantResponse.model_validate(tenant).model_copy(
        update={
            "resend_enabled": bool(settings.resend_api_key),
            "slack_webhook_url": mask_optional_webhook(
                tenant.slack_webhook_url, secret_key=settings.secret_key
            ),
        }
    )


@router.post("", response_model=TenantCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_tenant(
    payload: TenantCreateRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
    audit_guard: Annotated[PublicAuditGuard, Depends(get_public_audit_guard)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TenantCreateResponse:
    """Provision a new B2B tenant account (always starts on Free until Stripe webhook activates paid tier)."""
    client_ip = extract_client_ip(request, settings=settings)
    await audit_guard.enforce_tenant_registration_rate_limit(client_ip=client_ip)
    await audit_guard.verify_turnstile(
        turnstile_token=payload.turnstile_token,
        client_ip=client_ip,
    )

    normalized_email = payload.email.strip().lower()
    existing = (
        await session.execute(select(Tenant).where(Tenant.email == normalized_email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Impossible de créer ce compte avec les informations fournies. "
                "Si vous possédez déjà un compte, connectez-vous."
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

    # Prevent unauthenticated privilege escalation: paid tiers are activated exclusively by signed Stripe webhooks
    initial_plan = PlanTier.FREE
    max_stores, _ = PLAN_LIMITS[initial_plan]
    default_interval = PLAN_DEFAULT_INTERVAL_MINUTES[initial_plan]
    raw_key, key_prefix, key_hash = generate_api_key()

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
    await session.commit()
    await session.refresh(tenant)

    base_resp = _serialize_tenant(tenant, settings)
    return TenantCreateResponse(
        **base_resp.model_dump(),
        api_key=raw_key,
    )


@router.get("/me", response_model=TenantResponse)
async def get_my_tenant(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TenantResponse:
    """Return the authenticated tenant profile and plan limits."""
    return _serialize_tenant(tenant, settings)


@router.get("/api-keys", response_model=list[ApiKeyResponse])
async def list_api_keys(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> list[ApiKeyResponse]:
    """List tenant API keys (prefixes and scopes only; plaintext is never stored or re-shown)."""
    rows = (
        (
            await session.execute(
                select(ApiKey)
                .where(ApiKey.tenant_id == tenant.id)
                .order_by(desc(ApiKey.created_at))
            )
        )
        .scalars()
        .all()
    )
    return [ApiKeyResponse.model_validate(row) for row in rows]


@router.post(
    "/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_scoped_api_key(
    payload: ApiKeyCreateRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> ApiKeyCreateResponse:
    """Create a new scoped API key (e.g. `ci:pr_check` for GitHub Actions PR checks)."""
    dedup_scopes = list(dict.fromkeys(payload.scopes))
    is_ci_only = dedup_scopes == [ApiKeyScope.CI_PR_CHECK.value]
    raw_key, key_prefix, key_hash = generate_api_key(
        prefix=CI_API_KEY_PREFIX if is_ci_only else "ss_live_"
    )
    key_row = ApiKey(
        tenant_id=tenant.id,
        name=payload.name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=dedup_scopes,
        is_active=True,
    )
    session.add(key_row)
    await session.commit()
    await session.refresh(key_row)

    base = ApiKeyResponse.model_validate(key_row)
    return ApiKeyCreateResponse(**base.model_dump(), api_key=raw_key)


@router.post("/api-keys/rotate", response_model=ApiKeyCreateResponse)
async def rotate_primary_api_key(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> ApiKeyCreateResponse:
    """Rotate the primary `full` API key immediately without disrupting `ci:pr_check` keys."""
    now = datetime.now(UTC)
    existing_keys = (
        (
            await session.execute(
                select(ApiKey).where(
                    ApiKey.tenant_id == tenant.id,
                    ApiKey.is_active.is_(True),
                )
            )
        )
        .scalars()
        .all()
    )
    for row in existing_keys:
        if ApiKeyScope.FULL.value in (row.scopes or []):
            row.is_active = False
            row.revoked_at = now

    raw_key, key_prefix, key_hash = generate_api_key()
    tenant.api_key_hash = key_hash
    tenant.api_key_prefix = key_prefix
    tenant.updated_at = now

    new_key = ApiKey(
        tenant_id=tenant.id,
        name="Clé principale (rotatée)",
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=[ApiKeyScope.FULL.value],
        is_active=True,
        created_at=now,
    )
    session.add(new_key)
    await session.commit()
    await session.refresh(new_key)

    base = ApiKeyResponse.model_validate(new_key)
    return ApiKeyCreateResponse(**base.model_dump(), api_key=raw_key)


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> None:
    """Revoke a specific tenant API key."""
    key_row = (
        await session.execute(
            select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant.id)
        )
    ).scalar_one_or_none()
    if key_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found.",
        )

    now = datetime.now(UTC)
    key_row.is_active = False
    key_row.revoked_at = now
    if tenant.api_key_hash == key_row.key_hash:
        # Invalidate legacy Tenant.api_key_hash column so revoked key can never fall back
        _, fallback_prefix, fallback_hash = generate_api_key()
        tenant.api_key_hash = fallback_hash
        tenant.api_key_prefix = fallback_prefix
        tenant.updated_at = now

    await session.commit()

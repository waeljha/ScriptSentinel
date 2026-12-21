"""Tenant registration and profile endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    db_session_dep,
    get_current_tenant,
    get_public_audit_guard,
    get_ssrf_guard,
)
from app.api.schemas import TenantCreateRequest, TenantCreateResponse, TenantResponse
from app.api.security import generate_api_key
from app.config import Settings, get_settings
from app.db.models import PLAN_DEFAULT_INTERVAL_MINUTES, PLAN_LIMITS, PlanTier, Tenant
from app.scanner.ssrf_guard import SSRFGuard
from app.services.public_audit_guard import PublicAuditGuard, extract_client_ip

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])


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

    validated_slack: str | None = None
    if payload.slack_webhook_url:
        validated_slack = (await ssrf_guard.validate_url(payload.slack_webhook_url)).normalized_url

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
        slack_webhook_url=validated_slack,
    )
    session.add(tenant)
    await session.commit()
    await session.refresh(tenant)

    base_resp = TenantResponse.model_validate(tenant).model_copy(
        update={"resend_enabled": bool(settings.resend_api_key)}
    )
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
    return TenantResponse.model_validate(tenant).model_copy(
        update={"resend_enabled": bool(settings.resend_api_key)}
    )

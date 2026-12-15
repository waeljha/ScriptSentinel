"""Tenant registration and profile endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import db_session_dep, get_current_tenant, get_ssrf_guard
from app.api.schemas import TenantCreateRequest, TenantCreateResponse, TenantResponse
from app.api.security import generate_api_key
from app.db.models import PLAN_LIMITS, Tenant
from app.scanner.ssrf_guard import SSRFGuard

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])


@router.post("", response_model=TenantCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_tenant(
    payload: TenantCreateRequest,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    ssrf_guard: Annotated[SSRFGuard, Depends(get_ssrf_guard)],
) -> TenantCreateResponse:
    """Provision a new B2B tenant account and return its one-time plaintext API key."""
    normalized_email = payload.email.strip().lower()
    existing = (
        await session.execute(select(Tenant).where(Tenant.email == normalized_email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A tenant with email '{normalized_email}' already exists.",
        )

    validated_slack: str | None = None
    if payload.slack_webhook_url:
        validated_slack = (await ssrf_guard.validate_url(payload.slack_webhook_url)).normalized_url

    max_stores, default_interval = PLAN_LIMITS[payload.plan]
    raw_key, key_prefix, key_hash = generate_api_key()

    tenant = Tenant(
        name=payload.name.strip(),
        email=normalized_email,
        api_key_hash=key_hash,
        api_key_prefix=key_prefix,
        plan=payload.plan.value,
        max_stores=max_stores,
        check_interval_minutes=default_interval,
        alert_email=(payload.alert_email or normalized_email).strip().lower(),
        slack_webhook_url=validated_slack,
    )
    session.add(tenant)
    await session.commit()
    await session.refresh(tenant)

    return TenantCreateResponse(
        **TenantResponse.model_validate(tenant).model_dump(),
        api_key=raw_key,
    )


@router.get("/me", response_model=TenantResponse)
async def get_my_tenant(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
) -> TenantResponse:
    """Return the authenticated tenant profile and plan limits."""
    return TenantResponse.model_validate(tenant)

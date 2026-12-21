"""FastAPI routes for Stripe subscription plans, Checkout, Customer Portal, and Webhooks."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import db_session_dep, get_billing_service, get_current_tenant
from app.api.schemas import (
    BillingCheckoutRequest,
    BillingCheckoutResponse,
    BillingPortalRequest,
    BillingPortalResponse,
    BillingSubscriptionStatusResponse,
    BillingWebhookResponse,
)
from app.db.models import Store, Tenant
from app.services.billing import (
    BillingConfigurationError,
    BillingService,
    BillingValidationError,
    PlanCatalogItem,
)
from app.services.billing_quotas import (
    count_tenant_monthly_runs,
    enforce_grace_period_if_expired,
    is_grace_period_expired,
    is_in_grace_period,
    monthly_run_limit_for_plan,
    video_retention_days_for_plan,
)

router = APIRouter(prefix="/api/v1/billing", tags=["billing"])


@router.get("/plans", response_model=list[PlanCatalogItem])
async def list_billing_plans(
    billing: Annotated[BillingService, Depends(get_billing_service)],
) -> list[PlanCatalogItem]:
    """Return the public 39€/89€/229€ HT self-serve subscription catalog."""
    return billing.get_plan_catalog()


@router.get("/subscription", response_model=BillingSubscriptionStatusResponse)
async def get_subscription_status(
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
) -> BillingSubscriptionStatusResponse:
    """Return the authenticated tenant's subscription tier, quotas, grace state, and usage."""
    if await enforce_grace_period_if_expired(session, tenant):
        await session.commit()
        await session.refresh(tenant)

    total_stores = int(
        (
            await session.execute(
                select(func.count(Store.id)).where(Store.tenant_id == tenant.id)
            )
        ).scalar_one()
        or 0
    )
    active_stores = int(
        (
            await session.execute(
                select(func.count(Store.id)).where(
                    Store.tenant_id == tenant.id, Store.is_active.is_(True)
                )
            )
        ).scalar_one()
        or 0
    )
    monthly_runs_used = await count_tenant_monthly_runs(session, tenant.id)
    return BillingSubscriptionStatusResponse(
        tenant_id=tenant.id,
        plan=tenant.plan,
        subscription_status=tenant.subscription_status,
        max_stores=tenant.max_stores,
        active_stores=active_stores,
        total_stores=total_stores,
        check_interval_minutes=tenant.check_interval_minutes,
        monthly_runs_used=monthly_runs_used,
        monthly_runs_limit=monthly_run_limit_for_plan(tenant.plan),
        video_retention_days=video_retention_days_for_plan(tenant.plan),
        payment_failed_at=tenant.payment_failed_at,
        grace_period_ends_at=tenant.grace_period_ends_at,
        in_grace_period=is_in_grace_period(tenant),
        grace_period_expired=is_grace_period_expired(tenant),
        stripe_customer_id=tenant.stripe_customer_id,
        stripe_subscription_id=tenant.stripe_subscription_id,
    )


@router.post("/checkout-session", response_model=BillingCheckoutResponse)
async def create_checkout_session(
    payload: BillingCheckoutRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    billing: Annotated[BillingService, Depends(get_billing_service)],
) -> BillingCheckoutResponse:
    """Create a Stripe Checkout Session for a paid self-serve plan."""
    try:
        result = await billing.create_checkout_session(
            session,
            tenant=tenant,
            plan=payload.plan,
            success_url=payload.success_url,
            cancel_url=payload.cancel_url,
        )
    except BillingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except BillingConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return BillingCheckoutResponse(
        session_id=result.session_id,
        checkout_url=result.checkout_url,
        customer_id=result.customer_id,
    )


@router.post("/portal-session", response_model=BillingPortalResponse)
async def create_portal_session(
    payload: BillingPortalRequest,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    billing: Annotated[BillingService, Depends(get_billing_service)],
) -> BillingPortalResponse:
    """Create a Stripe Customer Billing Portal session to manage invoices & subscription."""
    try:
        result = await billing.create_portal_session(
            tenant=tenant,
            return_url=payload.return_url,
        )
    except BillingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except BillingConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return BillingPortalResponse(
        portal_url=result.portal_url,
        customer_id=result.customer_id,
    )


@router.post("/webhook", response_model=BillingWebhookResponse)
async def stripe_webhook(
    request: Request,
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    billing: Annotated[BillingService, Depends(get_billing_service)],
    stripe_signature: Annotated[str | None, Header(alias="Stripe-Signature")] = None,
) -> BillingWebhookResponse:
    """Verify `Stripe-Signature` and process subscription lifecycle events."""
    raw_body = await request.body()
    try:
        result = await billing.process_webhook(
            session,
            payload=raw_body,
            stripe_signature=stripe_signature,
        )
    except BillingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except BillingConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return BillingWebhookResponse(
        received=True,
        event_id=result.event_id,
        event_type=result.event_type,
        handled=result.handled,
        duplicate=result.duplicate,
    )

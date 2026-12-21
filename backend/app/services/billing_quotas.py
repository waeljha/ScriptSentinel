"""Subscription quota accounting and 7-day payment-failure grace period rules."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import asc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    PLAN_LIMITS,
    PLAN_MONTHLY_RUNS,
    PLAN_VIDEO_RETENTION_DAYS,
    AuditRun,
    PlanTier,
    RunTrigger,
    Store,
    SubscriptionStatus,
    Tenant,
)

GRACE_PERIOD_DAYS = 7


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def parse_plan_tier(raw_plan: str | PlanTier) -> PlanTier:
    if isinstance(raw_plan, PlanTier):
        return raw_plan
    try:
        return PlanTier(raw_plan.lower())
    except ValueError:
        return PlanTier.FREE


def monthly_run_limit_for_plan(raw_plan: str | PlanTier) -> int:
    """Return the monthly run limit defined in the plan catalog (Free capped at 20 runs/month)."""
    return PLAN_MONTHLY_RUNS.get(parse_plan_tier(raw_plan), PLAN_MONTHLY_RUNS[PlanTier.FREE])


def video_retention_days_for_plan(raw_plan: str | PlanTier) -> int:
    """Return video evidence retention days defined in the plan catalog."""
    return PLAN_VIDEO_RETENTION_DAYS.get(parse_plan_tier(raw_plan), 7)


def is_in_grace_period(tenant: Tenant, *, now: datetime | None = None) -> bool:
    """Return True if tenant is `past_due` and still inside the 7-day grace window."""
    if tenant.subscription_status != SubscriptionStatus.PAST_DUE.value:
        return False
    if tenant.grace_period_ends_at is None:
        return False
    ref = _ensure_utc(now or datetime.now(UTC))
    return ref < _ensure_utc(tenant.grace_period_ends_at)


def is_grace_period_expired(tenant: Tenant, *, now: datetime | None = None) -> bool:
    """Return True if tenant's 7-day payment grace window has elapsed without payment recovery."""
    if tenant.grace_period_ends_at is None:
        return False
    if tenant.subscription_status not in {
        SubscriptionStatus.PAST_DUE.value,
        SubscriptionStatus.INACTIVE.value,
    }:
        return False
    if tenant.subscription_status == SubscriptionStatus.INACTIVE.value:
        return tenant.payment_failed_at is not None
    ref = _ensure_utc(now or datetime.now(UTC))
    return ref >= _ensure_utc(tenant.grace_period_ends_at)


def start_grace_period(tenant: Tenant, *, now: datetime | None = None) -> datetime:
    """Enter `past_due` with a fixed 7-day grace deadline (idempotent across retry failures)."""
    ref = _ensure_utc(now or datetime.now(UTC))
    tenant.subscription_status = SubscriptionStatus.PAST_DUE.value
    if tenant.payment_failed_at is None:
        tenant.payment_failed_at = ref
    if tenant.grace_period_ends_at is None:
        tenant.grace_period_ends_at = _ensure_utc(tenant.payment_failed_at) + timedelta(
            days=GRACE_PERIOD_DAYS
        )
    tenant.updated_at = ref
    return _ensure_utc(tenant.grace_period_ends_at)


def clear_grace_period(tenant: Tenant, *, now: datetime | None = None) -> None:
    """Clear payment failure & grace timestamps after payment recovery or cancellation."""
    tenant.payment_failed_at = None
    tenant.grace_period_ends_at = None
    tenant.updated_at = _ensure_utc(now or datetime.now(UTC))


async def enforce_grace_period_if_expired(
    session: AsyncSession,
    tenant: Tenant,
    *,
    now: datetime | None = None,
) -> bool:
    """Suspend paid monitoring once the 7-day grace window expires while preserving read access.

    When expired:
    - Transitions `subscription_status` from `past_due` -> `inactive` (keeps Stripe IDs so
      `invoice.paid` can seamlessly reactivate).
    - Clamps monitoring cadence to Free (`360m`) and pauses excess active stores beyond Free (1)
      without deleting stores, historical runs, or WebM evidence.
    """
    ref = _ensure_utc(now or datetime.now(UTC))
    if (
        tenant.subscription_status != SubscriptionStatus.PAST_DUE.value
        or tenant.grace_period_ends_at is None
        or ref < _ensure_utc(tenant.grace_period_ends_at)
    ):
        return False

    free_max_stores, free_interval = PLAN_LIMITS[PlanTier.FREE]
    tenant.subscription_status = SubscriptionStatus.INACTIVE.value
    tenant.updated_at = ref

    stores = (
        (
            await session.execute(
                select(Store)
                .where(Store.tenant_id == tenant.id)
                .order_by(asc(Store.created_at))
            )
        )
        .scalars()
        .all()
    )

    active_seen = 0
    for store in stores:
        store.check_interval_minutes = max(store.check_interval_minutes, free_interval)
        if store.is_active:
            active_seen += 1
            if active_seen > free_max_stores:
                store.is_active = False

    return True


async def count_tenant_monthly_runs(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> int:
    """Count non-public runs created by `tenant_id` in the current UTC calendar month."""
    ref = _ensure_utc(now or datetime.now(UTC))
    month_start = ref.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    stmt = select(func.count(AuditRun.id)).where(
        AuditRun.tenant_id == tenant_id,
        AuditRun.trigger != RunTrigger.PUBLIC_AUDIT.value,
        AuditRun.created_at >= month_start,
    )
    return int((await session.execute(stmt)).scalar_one() or 0)


@dataclass(frozen=True, slots=True)
class QuotaCheckResult:
    allowed: bool
    reason: str | None
    monthly_runs_used: int
    monthly_runs_limit: int | None


async def check_tenant_run_eligibility(
    session: AsyncSession,
    tenant: Tenant,
    *,
    now: datetime | None = None,
) -> QuotaCheckResult:
    """Verify grace-period status and monthly run quota before launching a store run."""
    ref = _ensure_utc(now or datetime.now(UTC))
    await enforce_grace_period_if_expired(session, tenant, now=ref)

    used = await count_tenant_monthly_runs(session, tenant.id, now=ref)
    limit = monthly_run_limit_for_plan(tenant.plan)

    if is_grace_period_expired(tenant, now=ref):
        return QuotaCheckResult(
            allowed=False,
            reason=(
                "La période de grâce de 7 jours après échec de paiement a expiré. "
                "Mettez à jour votre moyen de paiement via le portail Stripe pour relancer les audits."
            ),
            monthly_runs_used=used,
            monthly_runs_limit=limit,
        )

    if (
        tenant.plan != PlanTier.FREE.value
        and tenant.subscription_status == SubscriptionStatus.CANCELED.value
    ):
        return QuotaCheckResult(
            allowed=False,
            reason="Votre abonnement est annulé. Souscrivez un plan pour lancer de nouveaux audits.",
            monthly_runs_used=used,
            monthly_runs_limit=limit,
        )

    if limit is not None and used >= limit:
        return QuotaCheckResult(
            allowed=False,
            reason=(
                f"Quota mensuel atteint ({used}/{limit} runs ce mois-ci pour l'offre {tenant.plan}). "
                "Passez à l'offre supérieure pour augmenter votre capacité."
            ),
            monthly_runs_used=used,
            monthly_runs_limit=limit,
        )

    return QuotaCheckResult(
        allowed=True,
        reason=None,
        monthly_runs_used=used,
        monthly_runs_limit=limit,
    )

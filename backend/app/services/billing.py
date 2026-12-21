"""Stripe subscription billing service (Starter 39€, Professional 89€, Agency 229€) & webhooks.

Manages:
- Plan catalog metadata (pricing in EUR, store quotas, 6h/1h/15m monitoring cadences)
- Stripe Customer & Checkout Session creation (`mode="subscription"`)
- Stripe Customer Billing Portal session creation
- Cryptographically verified Stripe webhooks (`Stripe-Signature` HMAC verification)
- Automatic synchronization of tenant quotas, store check intervals, and excess store pausing on downgrade/cancel
"""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import stripe
import structlog
from pydantic import BaseModel
from sqlalchemy import asc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db.models import (
    PLAN_DEFAULT_INTERVAL_MINUTES,
    PLAN_LIMITS,
    PLAN_MONTHLY_RUNS,
    PLAN_VIDEO_RETENTION_DAYS,
    PlanTier,
    Store,
    StripeWebhookEvent,
    SubscriptionStatus,
    Tenant,
)
from app.services.billing_quotas import (
    clear_grace_period,
    start_grace_period,
)
from app.services.notifications import NotificationService

logger = structlog.get_logger(__name__)


class BillingConfigurationError(RuntimeError):
    """Raised when Stripe secret keys are missing in the current environment."""


class BillingValidationError(ValueError):
    """Raised on invalid plan tier selection, missing customer, or bad webhook signature."""


class PlanCatalogItem(BaseModel):
    """Publicly exposed subscription plan specification."""

    tier: PlanTier
    name: str
    price_eur_monthly: int
    currency: str = "EUR"
    tax_included: bool = False
    max_stores: int
    check_interval_minutes: int
    monthly_runs: int
    video_retention_days: int
    stripe_price_id: str
    features: list[str]


@dataclass(frozen=True, slots=True)
class CheckoutSessionResult:
    session_id: str
    checkout_url: str
    customer_id: str


@dataclass(frozen=True, slots=True)
class PortalSessionResult:
    portal_url: str
    customer_id: str


@dataclass(frozen=True, slots=True)
class WebhookProcessResult:
    event_id: str
    event_type: str
    handled: bool
    duplicate: bool = False
    tenant_id: uuid.UUID | None = None


class StripeGateway(Protocol):
    """Protocol abstracting Stripe network operations for clean async execution & DI."""

    async def create_customer(
        self, *, email: str, name: str, tenant_id: str
    ) -> str: ...

    async def create_checkout_session(
        self,
        *,
        customer_id: str,
        price_id: str,
        tenant_id: str,
        plan_value: str,
        success_url: str,
        cancel_url: str,
    ) -> tuple[str, str]: ...

    async def create_billing_portal_session(
        self, *, customer_id: str, return_url: str
    ) -> str: ...

    def construct_webhook_event(
        self, *, payload: bytes, sig_header: str, webhook_secret: str
    ) -> dict[str, Any]: ...


class LiveStripeGateway:
    """Production Stripe SDK gateway using `stripe.StripeClient` & `stripe.Webhook`."""

    def __init__(self, secret_key: str) -> None:
        self._client = stripe.StripeClient(secret_key)

    async def create_customer(
        self, *, email: str, name: str, tenant_id: str
    ) -> str:
        def _call() -> str:
            customer = self._client.customers.create(
                params={
                    "email": email,
                    "name": name,
                    "metadata": {"tenant_id": tenant_id},
                }
            )
            return str(customer.id)

        return await asyncio.to_thread(_call)

    async def create_checkout_session(
        self,
        *,
        customer_id: str,
        price_id: str,
        tenant_id: str,
        plan_value: str,
        success_url: str,
        cancel_url: str,
    ) -> tuple[str, str]:
        def _call() -> tuple[str, str]:
            session = self._client.checkout.sessions.create(
                params={
                    "mode": "subscription",
                    "customer": customer_id,
                    "client_reference_id": tenant_id,
                    "line_items": [{"price": price_id, "quantity": 1}],
                    "success_url": success_url,
                    "cancel_url": cancel_url,
                    "allow_promotion_codes": True,
                    "metadata": {"tenant_id": tenant_id, "plan": plan_value},
                    "subscription_data": {
                        "metadata": {"tenant_id": tenant_id, "plan": plan_value}
                    },
                }
            )
            if not session.url:
                raise BillingValidationError("Stripe did not return a checkout redirect URL.")
            return str(session.id), str(session.url)

        return await asyncio.to_thread(_call)

    async def create_billing_portal_session(
        self, *, customer_id: str, return_url: str
    ) -> str:
        def _call() -> str:
            portal = self._client.billing_portal.sessions.create(
                params={
                    "customer": customer_id,
                    "return_url": return_url,
                }
            )
            return str(portal.url)

        return await asyncio.to_thread(_call)

    def construct_webhook_event(
        self, *, payload: bytes, sig_header: str, webhook_secret: str
    ) -> dict[str, Any]:
        try:
            event = stripe.Webhook.construct_event(
                payload=payload,
                sig_header=sig_header,
                secret=webhook_secret,
            )
        except (ValueError, stripe.SignatureVerificationError) as exc:
            raise BillingValidationError(f"Invalid Stripe webhook signature: {exc}") from exc

        if isinstance(event, dict):
            return event
        # StripeObject -> plain dict via JSON serialization
        return dict(json.loads(str(event)))


def _map_stripe_subscription_status(raw_status: str | None) -> str:
    mapping = {
        "active": SubscriptionStatus.ACTIVE.value,
        "trialing": SubscriptionStatus.TRIALING.value,
        "past_due": SubscriptionStatus.PAST_DUE.value,
        "unpaid": SubscriptionStatus.PAST_DUE.value,
        "canceled": SubscriptionStatus.CANCELED.value,
        "incomplete": SubscriptionStatus.INACTIVE.value,
        "incomplete_expired": SubscriptionStatus.CANCELED.value,
        "paused": SubscriptionStatus.INACTIVE.value,
    }
    return mapping.get((raw_status or "").lower(), SubscriptionStatus.INACTIVE.value)


class BillingService:
    """Orchestrates Stripe subscription checkout, portal sessions, and webhook syncing."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        gateway: StripeGateway | None = None,
        notification_service: NotificationService | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._gateway = gateway
        self._notifications = notification_service or NotificationService(settings=self._settings)

    def _require_gateway(self) -> StripeGateway:
        if self._gateway is not None:
            return self._gateway
        if not self._settings.stripe_secret_key:
            raise BillingConfigurationError(
                "STRIPE_SECRET_KEY is not configured on this ScriptSentinel instance."
            )
        self._gateway = LiveStripeGateway(self._settings.stripe_secret_key)
        return self._gateway

    def get_plan_catalog(self) -> list[PlanCatalogItem]:
        """Return the three commercial ScriptSentinel subscription plans (EUR HT)."""
        return [
            PlanCatalogItem(
                tier=PlanTier.STARTER,
                name="Starter",
                price_eur_monthly=39,
                max_stores=PLAN_LIMITS[PlanTier.STARTER][0],
                check_interval_minutes=PLAN_LIMITS[PlanTier.STARTER][1],
                monthly_runs=PLAN_MONTHLY_RUNS[PlanTier.STARTER] or 150,
                video_retention_days=PLAN_VIDEO_RETENTION_DAYS[PlanTier.STARTER],
                stripe_price_id=self._settings.stripe_price_starter,
                features=[
                    "1 boutique Shopify surveillée (parcours dual-viewport mobile + desktop)",
                    "150 runs/mois : vérification toutes les 6 heures + consensus anti-faux-positif",
                    "Détection Checkout Hijacking & inventaire Script Tags Mars 2027",
                    "Preuve vidéo WebM (rétention 14 jours) & alertes Email / Slack",
                ],
            ),
            PlanCatalogItem(
                tier=PlanTier.PROFESSIONAL,
                name="Professional",
                price_eur_monthly=89,
                max_stores=PLAN_LIMITS[PlanTier.PROFESSIONAL][0],
                check_interval_minutes=PLAN_LIMITS[PlanTier.PROFESSIONAL][1],
                monthly_runs=PLAN_MONTHLY_RUNS[PlanTier.PROFESSIONAL] or 4000,
                video_retention_days=PLAN_VIDEO_RETENTION_DAYS[PlanTier.PROFESSIONAL],
                stripe_price_id=self._settings.stripe_price_professional,
                features=[
                    "Jusqu'à 5 boutiques Shopify surveillées (parcours dual-viewport mobile + desktop)",
                    "4 000 runs/mois : vérification toutes les 1 heure",
                    "Diff d'intégrité SHA-256 des scripts tiers & comparateur visuel SSIM",
                    "Diagnostic IA événementiel, preuve vidéo WebM (30 jours) & alertes Email / Slack",
                ],
            ),
            PlanCatalogItem(
                tier=PlanTier.AGENCY,
                name="Agency",
                price_eur_monthly=229,
                max_stores=PLAN_LIMITS[PlanTier.AGENCY][0],
                check_interval_minutes=PLAN_DEFAULT_INTERVAL_MINUTES[PlanTier.AGENCY],
                monthly_runs=PLAN_MONTHLY_RUNS[PlanTier.AGENCY],
                video_retention_days=PLAN_VIDEO_RETENTION_DAYS[PlanTier.AGENCY],
                stripe_price_id=self._settings.stripe_price_agency,
                features=[
                    "Jusqu'à 10 boutiques clientes incluses (vue multi-boutiques Agence)",
                    "10 000 runs/mois : cadence 1 h par défaut, 15 min activable sur boutiques prioritaires",
                    "Export PDF d'audit de conformité Shopify Mars 2027",
                    "Preuve vidéo WebM (rétention 90 jours), diff SHA-256, SSIM & webhooks Slack dédiés",
                ],
            ),
        ]

    def price_id_for_tier(self, tier: PlanTier) -> str:
        if tier == PlanTier.STARTER:
            return self._settings.stripe_price_starter
        if tier == PlanTier.PROFESSIONAL:
            return self._settings.stripe_price_professional
        if tier == PlanTier.AGENCY:
            return self._settings.stripe_price_agency
        raise BillingValidationError(
            f"Plan '{tier.value}' cannot be purchased via Stripe Checkout (choose starter, professional, or agency)."
        )

    def tier_for_price_id(self, price_id: str | None) -> PlanTier | None:
        if not price_id:
            return None
        lookup = {
            self._settings.stripe_price_starter: PlanTier.STARTER,
            self._settings.stripe_price_professional: PlanTier.PROFESSIONAL,
            self._settings.stripe_price_agency: PlanTier.AGENCY,
        }
        return lookup.get(price_id)

    async def create_checkout_session(
        self,
        session: AsyncSession,
        *,
        tenant: Tenant,
        plan: PlanTier,
        success_url: str | None = None,
        cancel_url: str | None = None,
    ) -> CheckoutSessionResult:
        """Ensure Stripe Customer exists and create a subscription Checkout Session."""
        price_id = self.price_id_for_tier(plan)
        gateway = self._require_gateway()

        customer_id = tenant.stripe_customer_id
        if not customer_id:
            customer_id = await gateway.create_customer(
                email=tenant.email,
                name=tenant.name,
                tenant_id=str(tenant.id),
            )
            tenant.stripe_customer_id = customer_id
            tenant.updated_at = datetime.now(UTC)
            await session.commit()
            await session.refresh(tenant)

        frontend = self._settings.frontend_url.rstrip("/")
        resolved_success = success_url or f"{frontend}/dashboard?checkout=success"
        resolved_cancel = cancel_url or f"{frontend}/dashboard?checkout=canceled"

        checkout_id, checkout_url = await gateway.create_checkout_session(
            customer_id=customer_id,
            price_id=price_id,
            tenant_id=str(tenant.id),
            plan_value=plan.value,
            success_url=resolved_success,
            cancel_url=resolved_cancel,
        )
        return CheckoutSessionResult(
            session_id=checkout_id,
            checkout_url=checkout_url,
            customer_id=customer_id,
        )

    async def create_portal_session(
        self,
        *,
        tenant: Tenant,
        return_url: str | None = None,
    ) -> PortalSessionResult:
        """Create a Stripe Billing Portal session for an existing subscriber."""
        if not tenant.stripe_customer_id:
            raise BillingValidationError(
                "No Stripe customer is linked to this account yet. Subscribe to a plan first."
            )
        gateway = self._require_gateway()
        frontend = self._settings.frontend_url.rstrip("/")
        resolved_return = return_url or f"{frontend}/dashboard"

        portal_url = await gateway.create_billing_portal_session(
            customer_id=tenant.stripe_customer_id,
            return_url=resolved_return,
        )
        return PortalSessionResult(
            portal_url=portal_url,
            customer_id=tenant.stripe_customer_id,
        )

    async def process_webhook(
        self,
        session: AsyncSession,
        *,
        payload: bytes,
        stripe_signature: str | None,
    ) -> WebhookProcessResult:
        """Verify Stripe webhook signature and apply subscription lifecycle updates."""
        if not stripe_signature:
            raise BillingValidationError("Missing Stripe-Signature header.")
        if not self._settings.stripe_webhook_secret:
            raise BillingConfigurationError("STRIPE_WEBHOOK_SECRET is not configured.")

        gateway = self._require_gateway()
        event = gateway.construct_webhook_event(
            payload=payload,
            sig_header=stripe_signature,
            webhook_secret=self._settings.stripe_webhook_secret,
        )

        event_id = str(event.get("id") or "evt_unknown")
        event_type = str(event.get("type") or "")
        data_object: dict[str, Any] = dict(event.get("data", {}).get("object") or {})

        # DB-backed webhook idempotency: skip already-processed Stripe event IDs
        if event_id and event_id != "evt_unknown":
            existing_event = (
                await session.execute(
                    select(StripeWebhookEvent).where(StripeWebhookEvent.event_id == event_id)
                )
            ).scalar_one_or_none()
            if existing_event is not None:
                logger.info(
                    "stripe_webhook_duplicate_ignored",
                    event_id=event_id,
                    event_type=event_type,
                )
                return WebhookProcessResult(
                    event_id=event_id,
                    event_type=event_type,
                    handled=False,
                    duplicate=True,
                    tenant_id=existing_event.tenant_id,
                )

        handled = False
        tenant: Tenant | None = None
        should_send_welcome = False
        welcome_plan: PlanTier | None = None

        if event_type == "checkout.session.completed":
            tenant, welcome_plan = await self._handle_checkout_completed(session, data_object)
            handled = tenant is not None
            should_send_welcome = tenant is not None and tenant.welcome_email_sent_at is None
        elif event_type in {"customer.subscription.created", "customer.subscription.updated"}:
            tenant = await self._handle_subscription_upserted(session, data_object)
            handled = tenant is not None
        elif event_type == "customer.subscription.deleted":
            tenant = await self._handle_subscription_deleted(session, data_object)
            handled = tenant is not None
        elif event_type == "invoice.payment_failed":
            tenant = await self._handle_invoice_payment_failed(session, data_object)
            handled = tenant is not None
        elif event_type == "invoice.paid":
            tenant = await self._handle_invoice_paid(session, data_object)
            handled = tenant is not None

        if event_id and event_id != "evt_unknown":
            session.add(
                StripeWebhookEvent(
                    event_id=event_id,
                    event_type=event_type,
                    tenant_id=tenant.id if tenant else None,
                    processed_at=datetime.now(UTC),
                )
            )

        if should_send_welcome and tenant is not None and welcome_plan is not None:
            sent, _ = await self._notifications.send_welcome_email(
                tenant=tenant,
                plan_name=welcome_plan.value.capitalize(),
                max_stores=tenant.max_stores,
                monthly_runs=PLAN_MONTHLY_RUNS.get(welcome_plan),
                check_interval_minutes=tenant.check_interval_minutes,
            )
            if sent:
                tenant.welcome_email_sent_at = datetime.now(UTC)

        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
            logger.info(
                "stripe_webhook_concurrent_duplicate_ignored",
                event_id=event_id,
                event_type=event_type,
            )
            return WebhookProcessResult(
                event_id=event_id,
                event_type=event_type,
                handled=False,
                duplicate=True,
                tenant_id=tenant.id if tenant else None,
            )

        logger.info(
            "stripe_webhook_processed",
            event_id=event_id,
            event_type=event_type,
            handled=handled,
            tenant_id=str(tenant.id) if tenant else None,
        )
        return WebhookProcessResult(
            event_id=event_id,
            event_type=event_type,
            handled=handled,
            duplicate=False,
            tenant_id=tenant.id if tenant else None,
        )

    async def _resolve_tenant(
        self,
        session: AsyncSession,
        *,
        tenant_id_raw: str | None = None,
        customer_id: str | None = None,
        subscription_id: str | None = None,
        customer_email: str | None = None,
    ) -> Tenant | None:
        if tenant_id_raw:
            try:
                tid = uuid.UUID(str(tenant_id_raw))
                found = (
                    await session.execute(select(Tenant).where(Tenant.id == tid))
                ).scalar_one_or_none()
                if found is not None:
                    return found
            except ValueError:
                pass

        if customer_id:
            found = (
                await session.execute(
                    select(Tenant).where(Tenant.stripe_customer_id == customer_id)
                )
            ).scalar_one_or_none()
            if found is not None:
                return found

        if subscription_id:
            found = (
                await session.execute(
                    select(Tenant).where(Tenant.stripe_subscription_id == subscription_id)
                )
            ).scalar_one_or_none()
            if found is not None:
                return found

        if customer_email and customer_email.strip():
            found = (
                await session.execute(
                    select(Tenant).where(Tenant.email == customer_email.strip().lower())
                )
            ).scalar_one_or_none()
            if found is not None:
                return found

        return None

    def _resolve_plan_from_object(self, obj: dict[str, Any]) -> PlanTier | None:
        metadata = obj.get("metadata") or {}
        plan_meta = metadata.get("plan")
        if isinstance(plan_meta, str):
            try:
                return PlanTier(plan_meta.lower())
            except ValueError:
                pass

        items = (obj.get("items") or {}).get("data") or []
        for item in items:
            price = item.get("price") or item.get("plan") or {}
            tier = self.tier_for_price_id(price.get("id"))
            if tier is not None:
                return tier
        return None

    async def _apply_plan_to_tenant_and_stores(
        self,
        session: AsyncSession,
        tenant: Tenant,
        new_plan: PlanTier,
    ) -> None:
        previous_default_interval = tenant.check_interval_minutes
        max_stores, min_interval = PLAN_LIMITS[new_plan]
        default_interval = PLAN_DEFAULT_INTERVAL_MINUTES[new_plan]

        tenant.plan = new_plan.value
        tenant.max_stores = max_stores
        tenant.check_interval_minutes = default_interval
        tenant.updated_at = datetime.now(UTC)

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
            # Clamp stores faster than the new plan allows, or upgrade stores on previous plan default
            if store.check_interval_minutes < min_interval:
                store.check_interval_minutes = min_interval
            elif store.check_interval_minutes == previous_default_interval:
                store.check_interval_minutes = default_interval

            if store.is_active:
                active_seen += 1
                if active_seen > max_stores:
                    # Pause excess active stores on downgrade/cancel without deleting data
                    store.is_active = False

    async def _handle_checkout_completed(
        self, session: AsyncSession, obj: dict[str, Any]
    ) -> tuple[Tenant | None, PlanTier | None]:
        metadata = obj.get("metadata") or {}
        tenant_id_raw = metadata.get("tenant_id") or obj.get("client_reference_id")
        customer_id = obj.get("customer")
        subscription_id = obj.get("subscription")
        customer_details = obj.get("customer_details") or {}
        customer_email = obj.get("customer_email") or customer_details.get("email")

        tenant = await self._resolve_tenant(
            session,
            tenant_id_raw=str(tenant_id_raw) if tenant_id_raw else None,
            customer_id=str(customer_id) if customer_id else None,
            subscription_id=str(subscription_id) if subscription_id else None,
            customer_email=str(customer_email) if customer_email else None,
        )
        if tenant is None:
            return None, None

        if customer_id:
            tenant.stripe_customer_id = str(customer_id)
        if subscription_id:
            tenant.stripe_subscription_id = str(subscription_id)
        tenant.subscription_status = SubscriptionStatus.ACTIVE.value
        clear_grace_period(tenant)

        plan = self._resolve_plan_from_object(obj) or PlanTier.STARTER
        await self._apply_plan_to_tenant_and_stores(session, tenant, plan)
        return tenant, plan

    async def _handle_subscription_upserted(
        self, session: AsyncSession, obj: dict[str, Any]
    ) -> Tenant | None:
        metadata = obj.get("metadata") or {}
        customer_id = obj.get("customer")
        subscription_id = obj.get("id")

        tenant = await self._resolve_tenant(
            session,
            tenant_id_raw=metadata.get("tenant_id"),
            customer_id=str(customer_id) if customer_id else None,
            subscription_id=str(subscription_id) if subscription_id else None,
        )
        if tenant is None:
            return None

        if customer_id:
            tenant.stripe_customer_id = str(customer_id)
        if subscription_id:
            tenant.stripe_subscription_id = str(subscription_id)

        mapped_status = _map_stripe_subscription_status(obj.get("status"))
        if mapped_status == SubscriptionStatus.PAST_DUE.value:
            start_grace_period(tenant)
        else:
            tenant.subscription_status = mapped_status
            if mapped_status in {
                SubscriptionStatus.ACTIVE.value,
                SubscriptionStatus.TRIALING.value,
                SubscriptionStatus.CANCELED.value,
            }:
                clear_grace_period(tenant)

        if mapped_status == SubscriptionStatus.CANCELED.value:
            await self._apply_plan_to_tenant_and_stores(session, tenant, PlanTier.FREE)
        else:
            resolved_plan = self._resolve_plan_from_object(obj)
            if resolved_plan is not None:
                await self._apply_plan_to_tenant_and_stores(session, tenant, resolved_plan)
            else:
                tenant.updated_at = datetime.now(UTC)

        return tenant

    async def _handle_subscription_deleted(
        self, session: AsyncSession, obj: dict[str, Any]
    ) -> Tenant | None:
        metadata = obj.get("metadata") or {}
        customer_id = obj.get("customer")
        subscription_id = obj.get("id")

        tenant = await self._resolve_tenant(
            session,
            tenant_id_raw=metadata.get("tenant_id"),
            customer_id=str(customer_id) if customer_id else None,
            subscription_id=str(subscription_id) if subscription_id else None,
        )
        if tenant is None:
            return None

        tenant.subscription_status = SubscriptionStatus.CANCELED.value
        tenant.stripe_subscription_id = None
        clear_grace_period(tenant)
        await self._apply_plan_to_tenant_and_stores(session, tenant, PlanTier.FREE)
        return tenant

    async def _handle_invoice_payment_failed(
        self,
        session: AsyncSession,
        obj: dict[str, Any],
    ) -> Tenant | None:
        customer_id = obj.get("customer")
        subscription_id = obj.get("subscription")
        customer_email = obj.get("customer_email")
        tenant = await self._resolve_tenant(
            session,
            customer_id=str(customer_id) if customer_id else None,
            subscription_id=str(subscription_id) if subscription_id else None,
            customer_email=str(customer_email) if customer_email else None,
        )
        if tenant is None:
            return None

        if customer_id and not tenant.stripe_customer_id:
            tenant.stripe_customer_id = str(customer_id)
        if subscription_id and not tenant.stripe_subscription_id:
            tenant.stripe_subscription_id = str(subscription_id)
        start_grace_period(tenant)
        return tenant

    async def _handle_invoice_paid(
        self,
        session: AsyncSession,
        obj: dict[str, Any],
    ) -> Tenant | None:
        customer_id = obj.get("customer")
        subscription_id = obj.get("subscription")
        customer_email = obj.get("customer_email")
        tenant = await self._resolve_tenant(
            session,
            customer_id=str(customer_id) if customer_id else None,
            subscription_id=str(subscription_id) if subscription_id else None,
            customer_email=str(customer_email) if customer_email else None,
        )
        if tenant is None:
            return None

        if customer_id and not tenant.stripe_customer_id:
            tenant.stripe_customer_id = str(customer_id)
        if subscription_id and not tenant.stripe_subscription_id:
            tenant.stripe_subscription_id = str(subscription_id)
        tenant.subscription_status = SubscriptionStatus.ACTIVE.value
        clear_grace_period(tenant)
        return tenant

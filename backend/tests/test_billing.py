"""Integration tests for Stripe subscriptions (Starter 39€, Pro 89€, Agency 229€) & signed webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import db_session_dep, get_billing_service, get_ssrf_guard
from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun, RunTrigger, Tenant
from app.main import create_app
from app.scanner.ssrf_guard import SSRFGuard
from app.services.billing import BillingService, BillingValidationError, LiveStripeGateway
from app.services.notifications import NotificationService


async def _public_dns_resolver(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


def _sign_stripe_payload(payload_bytes: bytes, secret: str, timestamp: int | None = None) -> str:
    ts = timestamp if timestamp is not None else int(time.time())
    signed_payload = f"{ts}.{payload_bytes.decode('utf-8')}".encode()
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


class FakeStripeGateway:
    """In-memory Stripe gateway using real Stripe HMAC-SHA256 webhook verification."""

    def __init__(self) -> None:
        self.customers: list[dict[str, str]] = []
        self.checkout_sessions: list[dict[str, str]] = []
        self.portal_sessions: list[dict[str, str]] = []
        self._live_verifier = LiveStripeGateway("sk_test_dummy_for_webhook_verification")

    async def create_customer(self, *, email: str, name: str, tenant_id: str) -> str:
        cid = f"cus_test_{len(self.customers) + 1}"
        self.customers.append({"id": cid, "email": email, "name": name, "tenant_id": tenant_id})
        return cid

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
        sid = f"cs_test_{len(self.checkout_sessions) + 1}"
        url = f"https://checkout.stripe.com/c/pay/{sid}"
        self.checkout_sessions.append(
            {
                "id": sid,
                "customer_id": customer_id,
                "price_id": price_id,
                "tenant_id": tenant_id,
                "plan": plan_value,
            }
        )
        return sid, url

    async def create_billing_portal_session(
        self, *, customer_id: str, return_url: str
    ) -> str:
        url = f"https://billing.stripe.com/p/session/{customer_id}"
        self.portal_sessions.append({"customer_id": customer_id, "return_url": return_url})
        return url

    def construct_webhook_event(
        self, *, payload: bytes, sig_header: str, webhook_secret: str
    ) -> dict[str, Any]:
        # Delegate to Stripe's real cryptographic HMAC signature verification!
        return self._live_verifier.construct_webhook_event(
            payload=payload,
            sig_header=sig_header,
            webhook_secret=webhook_secret,
        )


@pytest.fixture
async def billing_harness(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    db_file = tmp_path / "billing_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )
    webhook_secret = "whsec_test_scriptsentinel_secret_key"
    settings = Settings(
        environment="test",
        frontend_url="https://app.scriptsentinel.test",
        resend_api_key="re_test_welcome",
        alert_from_email="welcome@scriptsentinel.test",
        stripe_secret_key="sk_test_fake",
        stripe_webhook_secret=webhook_secret,
        stripe_price_starter="price_starter_39eur",
        stripe_price_professional="price_professional_89eur",
        stripe_price_agency="price_agency_229eur",
    )
    sent_welcome_emails: list[dict[str, Any]] = []

    async def _capture_email(params: dict[str, Any]) -> str:
        sent_welcome_emails.append(params)
        return f"re_welcome_{len(sent_welcome_emails)}"

    notifications = NotificationService(settings=settings, email_sender=_capture_email)
    gateway = FakeStripeGateway()
    billing_service = BillingService(
        settings=settings,
        gateway=gateway,
        notification_service=notifications,
    )

    app = create_app(settings=settings)
    app.state.db_session_factory = session_factory

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_billing_service] = lambda: billing_service
    app.dependency_overrides[get_ssrf_guard] = lambda: SSRFGuard(dns_resolver=_public_dns_resolver)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield {
            "client": client,
            "gateway": gateway,
            "webhook_secret": webhook_secret,
            "sent_emails": sent_welcome_emails,
            "session_factory": session_factory,
        }

    await engine.dispose()


def test_live_stripe_gateway_rejects_forged_webhook_signature() -> None:
    verifier = LiveStripeGateway("sk_test_dummy")
    payload = b'{"id":"evt_1","type":"invoice.paid"}'
    with pytest.raises(BillingValidationError):
        verifier.construct_webhook_event(
            payload=payload,
            sig_header="t=12345,v1=deadbeef",
            webhook_secret="whsec_real_secret",
        )


async def test_plan_catalog_checkout_portal_and_signed_webhook_lifecycle(
    billing_harness: dict[str, Any],
) -> None:
    client: httpx.AsyncClient = billing_harness["client"]
    webhook_secret: str = billing_harness["webhook_secret"]

    # 1. Verify public plan catalog (39€ Starter 6h, 89€ Pro 1h, 229€ Agency 15m HT)
    plans_resp = await client.get("/api/v1/billing/plans")
    assert plans_resp.status_code == 200
    plans = {p["tier"]: p for p in plans_resp.json()}
    assert plans["starter"]["price_eur_monthly"] == 39
    assert plans["starter"]["tax_included"] is False
    assert plans["starter"]["check_interval_minutes"] == 360
    assert plans["starter"]["max_stores"] == 1
    assert plans["starter"]["monthly_runs"] == 150
    assert plans["starter"]["video_retention_days"] == 14
    assert plans["professional"]["price_eur_monthly"] == 89
    assert plans["professional"]["tax_included"] is False
    assert plans["professional"]["check_interval_minutes"] == 60
    assert plans["professional"]["max_stores"] == 5
    assert plans["professional"]["monthly_runs"] == 4000
    assert plans["professional"]["video_retention_days"] == 30
    assert plans["agency"]["price_eur_monthly"] == 229
    assert plans["agency"]["tax_included"] is False
    assert plans["agency"]["check_interval_minutes"] == 60
    assert plans["agency"]["max_stores"] == 10
    assert plans["agency"]["monthly_runs"] == 10000
    assert plans["agency"]["video_retention_days"] == 90

    # 2. Create a Free tenant with 1 store (360m interval)
    t_resp = await client.post(
        "/api/v1/tenants",
        json={"name": "Agence Horizon", "email": "billing@horizon.agency", "plan": "free"},
    )
    assert t_resp.status_code == 201
    tenant = t_resp.json()
    tenant_id = tenant["id"]
    headers = {"X-API-Key": tenant["api_key"]}

    s1_resp = await client.post(
        "/api/v1/stores",
        headers=headers,
        json={"name": "Client 1", "url": "https://client-one.com"},
    )
    assert s1_resp.status_code == 201
    assert s1_resp.json()["check_interval_minutes"] == 360

    # Portal before subscribing fails cleanly with 400
    early_portal = await client.post("/api/v1/billing/portal-session", headers=headers, json={})
    assert early_portal.status_code == 400

    # Cannot purchase 'free' tier via Checkout
    free_checkout = await client.post(
        "/api/v1/billing/checkout-session",
        headers=headers,
        json={"plan": "free"},
    )
    assert free_checkout.status_code == 400

    # 3. Create Checkout Session for Agency (229€ / 15m / 25 stores)
    co_resp = await client.post(
        "/api/v1/billing/checkout-session",
        headers=headers,
        json={"plan": "agency"},
    )
    assert co_resp.status_code == 200
    co = co_resp.json()
    customer_id = co["customer_id"]
    assert co["checkout_url"].startswith("https://checkout.stripe.com/")

    # Portal now succeeds
    portal_resp = await client.post("/api/v1/billing/portal-session", headers=headers, json={})
    assert portal_resp.status_code == 200
    assert customer_id in portal_resp.json()["portal_url"]

    # 4. Unsigned / forged webhook is rejected with 400
    bad_wh = await client.post(
        "/api/v1/billing/webhook",
        content=b'{"id":"evt_bad","type":"checkout.session.completed"}',
        headers={"Stripe-Signature": "t=100,v1=invalid"},
    )
    assert bad_wh.status_code == 400

    # 5. Valid signed `checkout.session.completed` upgrades tenant to Agency (15m, 25 stores)
    checkout_event = json.dumps(
        {
            "id": "evt_checkout_agency",
            "object": "event",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": co["session_id"],
                    "customer": customer_id,
                    "subscription": "sub_agency_001",
                    "client_reference_id": tenant_id,
                    "metadata": {"tenant_id": tenant_id, "plan": "agency"},
                }
            },
        }
    ).encode("utf-8")
    wh1 = await client.post(
        "/api/v1/billing/webhook",
        content=checkout_event,
        headers={"Stripe-Signature": _sign_stripe_payload(checkout_event, webhook_secret)},
    )
    assert wh1.status_code == 200
    assert wh1.json()["handled"] is True

    sub_status = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub_status["plan"] == "agency"
    assert sub_status["subscription_status"] == "active"
    assert sub_status["max_stores"] == 10
    assert sub_status["check_interval_minutes"] == 60
    assert sub_status["monthly_runs_limit"] == 10000

    # Existing Store 1 automatically upgraded from 360m -> 60m (1h Agency default),
    # while priority stores on Agency can explicitly enable 15m monitoring!
    stores_after_upgrade = (await client.get("/api/v1/stores", headers=headers)).json()
    assert stores_after_upgrade["items"][0]["check_interval_minutes"] == 60

    # Add 2 more stores on Agency (one default 60m, one priority 15m)
    r_priority = await client.post(
        "/api/v1/stores",
        headers=headers,
        json={
            "name": "Client 2 Priority",
            "url": "https://client-two.com",
            "check_interval_minutes": 15,
        },
    )
    assert r_priority.status_code == 201
    assert r_priority.json()["check_interval_minutes"] == 15

    r_std = await client.post(
        "/api/v1/stores",
        headers=headers,
        json={"name": "Client 3", "url": "https://client-three.com"},
    )
    assert r_std.status_code == 201
    assert r_std.json()["check_interval_minutes"] == 60

    # 6. `customer.subscription.updated` downgrading to Professional (89€ / 60m / 5 stores)
    downgrade_event = json.dumps(
        {
            "id": "evt_sub_pro",
            "object": "event",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_agency_001",
                    "customer": customer_id,
                    "status": "active",
                    "items": {"data": [{"price": {"id": "price_professional_89eur"}}]},
                }
            },
        }
    ).encode("utf-8")
    wh2 = await client.post(
        "/api/v1/billing/webhook",
        content=downgrade_event,
        headers={"Stripe-Signature": _sign_stripe_payload(downgrade_event, webhook_secret)},
    )
    assert wh2.status_code == 200
    stores_pro = (await client.get("/api/v1/stores", headers=headers)).json()["items"]
    assert all(s["check_interval_minutes"] == 60 for s in stores_pro)

    # 7. `invoice.payment_failed` marks subscription past_due
    failed_inv = json.dumps(
        {
            "id": "evt_inv_fail",
            "object": "event",
            "type": "invoice.payment_failed",
            "data": {"object": {"customer": customer_id, "subscription": "sub_agency_001"}},
        }
    ).encode("utf-8")
    await client.post(
        "/api/v1/billing/webhook",
        content=failed_inv,
        headers={"Stripe-Signature": _sign_stripe_payload(failed_inv, webhook_secret)},
    )
    assert (
        await client.get("/api/v1/billing/subscription", headers=headers)
    ).json()["subscription_status"] == "past_due"

    # 8. `customer.subscription.deleted` cancels subscription, reverts to Free (1 store, 360m),
    # and pauses excess stores beyond 1 without deleting historical data!
    cancel_event = json.dumps(
        {
            "id": "evt_sub_del",
            "object": "event",
            "type": "customer.subscription.deleted",
            "data": {"object": {"id": "sub_agency_001", "customer": customer_id}},
        }
    ).encode("utf-8")
    wh_del = await client.post(
        "/api/v1/billing/webhook",
        content=cancel_event,
        headers={"Stripe-Signature": _sign_stripe_payload(cancel_event, webhook_secret)},
    )
    assert wh_del.status_code == 200

    final_sub = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert final_sub["plan"] == "free"
    assert final_sub["subscription_status"] == "canceled"
    assert final_sub["max_stores"] == 1
    assert final_sub["total_stores"] == 3
    assert final_sub["active_stores"] == 1
    # Welcome email sent exactly once on checkout.session.completed
    sent_emails: list[dict[str, Any]] = billing_harness["sent_emails"]
    assert len(sent_emails) == 1
    assert sent_emails[0]["to"] == ["billing@horizon.agency"]
    assert "Bienvenue" in sent_emails[0]["subject"]


async def test_webhook_idempotency_grace_period_7d_and_monthly_run_quota(
    billing_harness: dict[str, Any],
) -> None:
    client: httpx.AsyncClient = billing_harness["client"]
    webhook_secret: str = billing_harness["webhook_secret"]
    sent_emails: list[dict[str, Any]] = billing_harness["sent_emails"]
    session_factory: async_sessionmaker[AsyncSession] = billing_harness["session_factory"]

    # 1. Privilege escalation blocked on POST /api/v1/tenants (requesting agency still starts on free)
    t_resp = await client.post(
        "/api/v1/tenants",
        json={"name": "Maison Grace", "email": "grace@shop.fr", "plan": "agency"},
    )
    assert t_resp.status_code == 201
    tenant_data = t_resp.json()
    assert tenant_data["plan"] == "free"
    assert tenant_data["max_stores"] == 1
    assert tenant_data["resend_enabled"] is True
    headers = {"X-API-Key": tenant_data["api_key"]}
    tenant_id = tenant_data["id"]

    # Checkout sessions for all 3 commercial tiers (39€, 89€, 229€ HT)
    for tier, expected_price in (
        ("starter", "price_starter_39eur"),
        ("professional", "price_professional_89eur"),
        ("agency", "price_agency_229eur"),
    ):
        co = await client.post(
            "/api/v1/billing/checkout-session",
            headers=headers,
            json={"plan": tier},
        )
        assert co.status_code == 200
        assert co.json()["checkout_url"].startswith("https://checkout.stripe.com/")
        assert billing_harness["gateway"].checkout_sessions[-1]["price_id"] == expected_price

    customer_id = billing_harness["gateway"].customers[0]["id"]

    # 2. Activate Starter (150 runs/mo) via signed webhook + verify idempotency on replay
    checkout_payload = json.dumps(
        {
            "id": "evt_idempotent_starter_1",
            "object": "event",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_starter_1",
                    "customer": customer_id,
                    "subscription": "sub_starter_1",
                    "client_reference_id": tenant_id,
                    "metadata": {"tenant_id": tenant_id, "plan": "starter"},
                }
            },
        }
    ).encode("utf-8")
    first_wh = await client.post(
        "/api/v1/billing/webhook",
        content=checkout_payload,
        headers={"Stripe-Signature": _sign_stripe_payload(checkout_payload, webhook_secret)},
    )
    assert first_wh.status_code == 200
    assert first_wh.json()["handled"] is True
    assert first_wh.json()["duplicate"] is False
    assert len(sent_emails) == 1

    # Replaying the exact same Stripe event_id is a strict no-op (no duplicate welcome email!)
    replay_wh = await client.post(
        "/api/v1/billing/webhook",
        content=checkout_payload,
        headers={"Stripe-Signature": _sign_stripe_payload(checkout_payload, webhook_secret)},
    )
    assert replay_wh.status_code == 200
    assert replay_wh.json()["duplicate"] is True
    assert replay_wh.json()["handled"] is False
    assert len(sent_emails) == 1

    # Add store on Starter
    store_resp = await client.post(
        "/api/v1/stores",
        headers=headers,
        json={"name": "Grace Shop", "url": "https://grace-shop.fr"},
    )
    assert store_resp.status_code == 201
    store_id = store_resp.json()["id"]

    # 3. Payment failure triggers 7-day grace window; subsequent retry does NOT extend deadline
    fail_evt_1 = json.dumps(
        {
            "id": "evt_pay_fail_1",
            "object": "event",
            "type": "invoice.payment_failed",
            "data": {"object": {"customer": customer_id, "subscription": "sub_starter_1"}},
        }
    ).encode("utf-8")
    assert (
        await client.post(
            "/api/v1/billing/webhook",
            content=fail_evt_1,
            headers={"Stripe-Signature": _sign_stripe_payload(fail_evt_1, webhook_secret)},
        )
    ).status_code == 200

    sub_in_grace = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub_in_grace["subscription_status"] == "past_due"
    assert sub_in_grace["in_grace_period"] is True
    assert sub_in_grace["grace_period_expired"] is False
    initial_deadline = sub_in_grace["grace_period_ends_at"]
    assert initial_deadline is not None

    fail_evt_2 = json.dumps(
        {
            "id": "evt_pay_fail_2",
            "object": "event",
            "type": "invoice.payment_failed",
            "data": {"object": {"customer": customer_id, "subscription": "sub_starter_1"}},
        }
    ).encode("utf-8")
    await client.post(
        "/api/v1/billing/webhook",
        content=fail_evt_2,
        headers={"Stripe-Signature": _sign_stripe_payload(fail_evt_2, webhook_secret)},
    )
    sub_retry = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub_retry["grace_period_ends_at"] == initial_deadline

    # 4. Simulate grace expiration (> 7 days) -> transitions to inactive, blocks new runs with 402,
    #    while preserving read access to stores/runs and Stripe Billing Portal!
    async with session_factory() as session:
        t_row = (
            await session.execute(select(Tenant).where(Tenant.id == uuid.UUID(tenant_id)))
        ).scalar_one()
        t_row.payment_failed_at = datetime.now(UTC) - timedelta(days=8)
        t_row.grace_period_ends_at = datetime.now(UTC) - timedelta(days=1)
        await session.commit()

    sub_expired = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub_expired["subscription_status"] == "inactive"
    assert sub_expired["in_grace_period"] is False
    assert sub_expired["grace_period_expired"] is True

    blocked_audit = await client.post(
        f"/api/v1/stores/{store_id}/audit",
        headers=headers,
        json={"wait": False},
    )
    assert blocked_audit.status_code == 402
    assert (await client.get("/api/v1/stores", headers=headers)).status_code == 200
    assert (await client.post("/api/v1/billing/portal-session", headers=headers, json={})).status_code == 200

    # 5. `invoice.paid` restores active status & clears grace timestamps
    paid_evt = json.dumps(
        {
            "id": "evt_inv_recovered",
            "object": "event",
            "type": "invoice.paid",
            "data": {"object": {"customer": customer_id, "subscription": "sub_starter_1"}},
        }
    ).encode("utf-8")
    await client.post(
        "/api/v1/billing/webhook",
        content=paid_evt,
        headers={"Stripe-Signature": _sign_stripe_payload(paid_evt, webhook_secret)},
    )
    sub_restored = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub_restored["subscription_status"] == "active"
    assert sub_restored["grace_period_ends_at"] is None
    assert sub_restored["monthly_runs_limit"] == 150

    # 6. Monthly run quota enforcement (Starter = 150 runs/mo) -> 429 once reached
    now = datetime.now(UTC)
    async with session_factory() as session:
        for i in range(150):
            session.add(
                AuditRun(
                    store_id=uuid.UUID(store_id),
                    tenant_id=uuid.UUID(tenant_id),
                    public_token=f"tok_quota_{i}_{uuid.uuid4().hex[:8]}",
                    trigger=RunTrigger.SCHEDULED.value,
                    store_url="https://grace-shop.fr/",
                    store_domain="grace-shop.fr",
                    status="healthy",
                    report_payload={},
                    started_at=now,
                    created_at=now,
                )
            )
        await session.commit()

    quota_hit = await client.post(
        f"/api/v1/stores/{store_id}/audit",
        headers=headers,
        json={"wait": False},
    )
    assert quota_hit.status_code == 429

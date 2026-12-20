"""Integration tests for Stripe subscriptions (Starter 39€, Pro 89€, Agency 229€) & signed webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import db_session_dep, get_billing_service, get_ssrf_guard
from app.config import Settings
from app.db.base import Base
from app.main import create_app
from app.scanner.ssrf_guard import SSRFGuard
from app.services.billing import BillingService, BillingValidationError, LiveStripeGateway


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
        stripe_secret_key="sk_test_fake",
        stripe_webhook_secret=webhook_secret,
        stripe_price_starter="price_starter_39eur",
        stripe_price_professional="price_professional_89eur",
        stripe_price_agency="price_agency_229eur",
    )
    gateway = FakeStripeGateway()
    billing_service = BillingService(settings=settings, gateway=gateway)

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
    assert plans["agency"]["check_interval_minutes"] == 15
    assert plans["agency"]["max_stores"] == 25
    assert plans["agency"]["monthly_runs"] == 75000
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
    assert sub_status["max_stores"] == 25
    assert sub_status["check_interval_minutes"] == 15

    # Existing Store 1 automatically upgraded from 360m -> 15m!
    stores_after_upgrade = (await client.get("/api/v1/stores", headers=headers)).json()
    assert stores_after_upgrade["items"][0]["check_interval_minutes"] == 15

    # Add 2 more stores on Agency (total 3 active stores)
    for idx, domain in enumerate(["client-two.com", "client-three.com"], start=2):
        r = await client.post(
            "/api/v1/stores",
            headers=headers,
            json={"name": f"Client {idx}", "url": f"https://{domain}"},
        )
        assert r.status_code == 201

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

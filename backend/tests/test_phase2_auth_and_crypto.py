"""Phase 2 tests: AES-256-GCM v2 crypto + v1 compat, encrypted webhooks at rest,
HttpOnly cookie sessions, magic-link recovery, and scoped/rotatable API keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.crypto import (
    _derive_v1_subkeys,
    _v1_keystream,
    decrypt_secret,
    encrypt_secret,
)
from app.api.deps import (
    SESSION_COOKIE_NAME,
    db_session_dep,
    get_notification_service,
    get_ssrf_guard,
)
from app.config import Settings
from app.db.auth_models import User
from app.db.base import Base
from app.db.models import AuditRun, Incident, IncidentStatus, RunTrigger, Store, Tenant
from app.main import create_app
from app.scanner.models import IncidentSeverity, IncidentType, ScanStatus
from app.scanner.ssrf_guard import SSRFGuard
from app.services.notifications import NotificationService


async def _public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


def _build_legacy_v1_envelope(plaintext: str, *, secret_key: str) -> str:
    enc_key, mac_key = _derive_v1_subkeys(secret_key)
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = _v1_keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream, strict=True))
    mac = hmac.new(mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(nonce + mac + ciphertext).decode("ascii")
    return f"v1:{encoded}"


def test_crypto_v2_aesgcm_and_v1_legacy_read_compatibility() -> None:
    secret_key = "unit-test-master-secret-key-32chars"
    plain = "https://hooks.slack.com/services/T111/B222/SUPERSECRET"

    v2_env = encrypt_secret(plain, secret_key=secret_key)
    assert v2_env.startswith("v2:")
    assert "SUPERSECRET" not in v2_env
    assert decrypt_secret(v2_env, secret_key=secret_key) == plain

    with pytest.raises(ValueError):
        decrypt_secret(v2_env, secret_key="wrong-master-key")

    # Tampering flips GCM authentication tag check
    tampered = v2_env[:-2] + ("AA" if not v2_env.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_secret(tampered, secret_key=secret_key)

    # Legacy v1: envelope remains transparently readable
    v1_env = _build_legacy_v1_envelope(plain, secret_key=secret_key)
    assert v1_env.startswith("v1:")
    assert decrypt_secret(v1_env, secret_key=secret_key) == plain


@pytest.fixture
async def auth_harness(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'auth.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    settings = Settings(
        environment="test",
        secret_key="phase2-auth-secret-key-at-least-32-chars",
        frontend_url="http://localhost:3000",
        resend_api_key="re_test_magic_link",
        alert_from_email="auth@scriptsentinel.test",
    )
    sent_emails: list[dict[str, Any]] = []
    slack_posts: list[tuple[str, bytes]] = []

    async def _capture_email(params: dict[str, Any]) -> str:
        sent_emails.append(params)
        return f"re_msg_{len(sent_emails)}"

    def _capture_slack(req: httpx.Request) -> httpx.Response:
        slack_posts.append((str(req.url), req.content))
        return httpx.Response(200, text="ok")

    guard = SSRFGuard(dns_resolver=_public_dns)
    notifications = NotificationService(
        settings=settings,
        ssrf_guard=guard,
        email_sender=_capture_email,
        http_transport=httpx.MockTransport(_capture_slack),
    )

    app = create_app(settings=settings)
    app.state.db_session_factory = session_factory

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: guard
    app.dependency_overrides[get_notification_service] = lambda: notifications

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        yield {
            "client": client,
            "session_factory": session_factory,
            "settings": settings,
            "sent_emails": sent_emails,
            "slack_posts": slack_posts,
            "notifications": notifications,
        }

    await engine.dispose()


@pytest.mark.asyncio
async def test_cookie_auth_register_login_logout_and_encrypted_slack_webhooks(
    auth_harness: dict[str, Any],
) -> None:
    client: AsyncClient = auth_harness["client"]
    session_factory: async_sessionmaker[AsyncSession] = auth_harness["session_factory"]
    notifications: NotificationService = auth_harness["notifications"]
    slack_posts: list[tuple[str, bytes]] = auth_harness["slack_posts"]

    tenant_webhook = "https://hooks.slack.com/services/T100/B200/TENANTSECRET"
    store_webhook = "https://hooks.slack.com/services/T100/B200/STORESECRET"

    # 1. Register creates Tenant + Owner User + HttpOnly cookie session
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "name": "Agence Atelier",
            "email": "founder@atelier.fr",
            "password": "StrongPassword!2027",
            "slack_webhook_url": tenant_webhook,
        },
    )
    assert reg.status_code == 201
    assert SESSION_COOKIE_NAME in reg.cookies
    session_cookie_1 = reg.cookies[SESSION_COOKIE_NAME]
    reg_body = reg.json()
    assert reg_body["authenticated"] is True
    assert reg_body["user"]["role"] == "owner"
    assert reg_body["user"]["email"] == "founder@atelier.fr"
    assert "TENANTSECRET" not in (reg_body["tenant"]["slack_webhook_url"] or "")
    assert "hooks.slack.com" in (reg_body["tenant"]["slack_webhook_url"] or "")

    # 2. Verify Tenant.slack_webhook_url is encrypted at rest (`v2:`) in DB
    async with session_factory() as session:
        t_row = (
            await session.execute(select(Tenant).where(Tenant.email == "founder@atelier.fr"))
        ).scalar_one()
        assert t_row.slack_webhook_url is not None
        assert t_row.slack_webhook_url.startswith("v2:")
        assert "TENANTSECRET" not in t_row.slack_webhook_url

    # 3. Authenticated endpoints work purely via HttpOnly cookie (NO X-API-Key header!)
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "founder@atelier.fr"

    store_resp = await client.post(
        "/api/v1/stores",
        json={
            "name": "Atelier Shop",
            "url": "https://atelier-shop.fr",
            "slack_webhook_url": store_webhook,
        },
    )
    assert store_resp.status_code == 201
    store_data = store_resp.json()
    assert "STORESECRET" not in (store_data["slack_webhook_url"] or "")
    assert "hooks.slack.com" in (store_data["slack_webhook_url"] or "")

    # Verify Store.slack_webhook_url is encrypted at rest and NotificationService decrypts it on send
    async with session_factory() as session:
        s_row = (
            await session.execute(select(Store).where(Store.id == uuid.UUID(store_data["id"])))
        ).scalar_one()
        t_row = (
            await session.execute(select(Tenant).where(Tenant.id == s_row.tenant_id))
        ).scalar_one()
        assert s_row.slack_webhook_url is not None
        assert s_row.slack_webhook_url.startswith("v2:")
        assert "STORESECRET" not in s_row.slack_webhook_url

        now = datetime.now(UTC)
        run = AuditRun(
            id=uuid.uuid4(),
            store_id=s_row.id,
            tenant_id=t_row.id,
            public_token="tok_enc_slack_1",
            trigger=RunTrigger.MANUAL.value,
            store_url=s_row.url,
            store_domain=s_row.domain,
            status=ScanStatus.INCIDENT_DETECTED.value,
            started_at=now,
            finished_at=now,
            created_at=now,
        )
        inc = Incident(
            id=uuid.uuid4(),
            run_id=run.id,
            store_id=s_row.id,
            tenant_id=t_row.id,
            incident_type=IncidentType.CHECKOUT_HIJACKING.value,
            severity=IncidentSeverity.CRITICAL.value,
            status=IncidentStatus.OPEN.value,
            title="Hijack test",
            description="Test decrypt webhook",
            evidence={},
            ai_remediation_steps=[],
            created_at=now,
            updated_at=now,
        )
        res = await notifications.notify_run_incidents(
            run=run, incidents=[inc], store=s_row, tenant=t_row
        )
        assert res.slack_sent is True
        assert slack_posts[-1][0] == store_webhook

    # 4. Logout revokes session in DB; replaying old cookie fails with 401
    logout_resp = await client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 200
    assert (await client.get("/api/v1/auth/me")).status_code == 401

    client.cookies.set(SESSION_COOKIE_NAME, session_cookie_1)
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    client.cookies.clear()

    # 5. Password login rejects wrong password and succeeds with right password
    bad_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "founder@atelier.fr", "password": "WrongPassword"},
    )
    assert bad_login.status_code == 401

    good_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "founder@atelier.fr", "password": "StrongPassword!2027"},
    )
    assert good_login.status_code == 200
    assert SESSION_COOKIE_NAME in good_login.cookies
    assert (await client.get("/api/v1/stores")).status_code == 200


@pytest.mark.asyncio
async def test_magic_link_recovery_single_use_and_legacy_tenant_upgrade(
    auth_harness: dict[str, Any],
) -> None:
    client: AsyncClient = auth_harness["client"]
    sent_emails: list[dict[str, Any]] = auth_harness["sent_emails"]
    session_factory: async_sessionmaker[AsyncSession] = auth_harness["session_factory"]

    # Provision a legacy tenant via POST /api/v1/tenants (no User row yet)
    legacy = await client.post(
        "/api/v1/tenants",
        json={"name": "Legacy Shop", "email": "legacy@shop.fr"},
    )
    assert legacy.status_code == 201

    # Request magic link for unknown email -> neutral 200, no email sent
    unknown = await client.post(
        "/api/v1/auth/magic-link",
        json={"email": "nobody@unknown.test"},
    )
    assert unknown.status_code == 200
    assert len(sent_emails) == 0

    # Request magic link for legacy tenant -> creates owner User and emails single-use link
    req_ml = await client.post(
        "/api/v1/auth/magic-link",
        json={"email": "legacy@shop.fr"},
    )
    assert req_ml.status_code == 200
    assert len(sent_emails) == 1
    match = re.search(r"magic_token=([A-Za-z0-9_\-]+)", sent_emails[0]["text"])
    assert match is not None
    magic_token = match.group(1)

    # Verify magic link + set new password -> establishes HttpOnly cookie session
    verify = await client.post(
        "/api/v1/auth/magic-link/verify",
        json={"token": magic_token, "new_password": "RecoveredPassword!2027"},
    )
    assert verify.status_code == 200
    assert SESSION_COOKIE_NAME in verify.cookies
    assert verify.json()["user"]["email"] == "legacy@shop.fr"

    # Replaying the same single-use magic link fails with 401
    replay = await client.post(
        "/api/v1/auth/magic-link/verify",
        json={"token": magic_token},
    )
    assert replay.status_code == 401

    # Expired magic link fails with 401
    await client.post("/api/v1/auth/magic-link", json={"email": "legacy@shop.fr"})
    match2 = re.search(r"magic_token=([A-Za-z0-9_\-]+)", sent_emails[-1]["text"])
    assert match2 is not None
    expired_token = match2.group(1)
    async with session_factory() as session:
        u = (await session.execute(select(User).where(User.email == "legacy@shop.fr"))).scalar_one()
        u.magic_link_expires_at = datetime.now(UTC) - timedelta(minutes=1)
        await session.commit()
    expired_resp = await client.post(
        "/api/v1/auth/magic-link/verify",
        json={"token": expired_token},
    )
    assert expired_resp.status_code == 401


@pytest.mark.asyncio
async def test_scoped_ci_api_keys_and_primary_key_rotation(
    auth_harness: dict[str, Any],
) -> None:
    client: AsyncClient = auth_harness["client"]

    # Create tenant & capture initial primary full API key
    t_resp = await client.post(
        "/api/v1/tenants",
        json={"name": "CI Store Co", "email": "ci@store.test"},
    )
    assert t_resp.status_code == 201
    old_full_key = t_resp.json()["api_key"]
    full_headers = {"X-API-Key": old_full_key}

    store = (
        await client.post(
            "/api/v1/stores",
            headers=full_headers,
            json={"name": "Headless Store", "url": "https://headless.store.test"},
        )
    ).json()
    store_id = store["id"]

    # Create restricted `ci:pr_check` API key
    ci_resp = await client.post(
        "/api/v1/tenants/api-keys",
        headers=full_headers,
        json={"name": "GitHub Actions CSP Check", "scopes": ["ci:pr_check"]},
    )
    assert ci_resp.status_code == 201
    ci_key = ci_resp.json()["api_key"]
    ci_key_id = ci_resp.json()["id"]
    assert ci_key.startswith("ss_ci_")
    ci_headers = {"X-API-Key": ci_key}

    # CI key succeeds on POST /csp/pr-check
    pr_ok = await client.post(
        f"/api/v1/stores/{store_id}/csp/pr-check",
        headers=ci_headers,
        json={
            "base_policy": "default-src 'self'",
            "head_policy": "default-src 'self'; script-src 'self' https://js.stripe.com",
        },
    )
    assert pr_ok.status_code == 200
    assert pr_ok.json()["verdict"] in {"pass", "warn"}

    # CI key is strictly forbidden (403) on store listing and tenant profile
    assert (await client.get("/api/v1/stores", headers=ci_headers)).status_code == 403
    assert (await client.get("/api/v1/tenants/me", headers=ci_headers)).status_code == 403

    # Rotate primary key -> old full key immediately returns 401, new key works, CI key still works!
    rot = await client.post("/api/v1/tenants/api-keys/rotate", headers=full_headers)
    assert rot.status_code == 200
    new_full_key = rot.json()["api_key"]
    assert new_full_key != old_full_key

    assert (await client.get("/api/v1/tenants/me", headers=full_headers)).status_code == 401
    assert (
        await client.get("/api/v1/tenants/me", headers={"X-API-Key": new_full_key})
    ).status_code == 200
    assert (
        await client.post(
            f"/api/v1/stores/{store_id}/csp/pr-check",
            headers=ci_headers,
            json={"base_policy": "default-src 'self'", "head_policy": "default-src 'self'"},
        )
    ).status_code == 200

    # Revoking the CI key invalidates it immediately (401)
    del_resp = await client.delete(
        f"/api/v1/tenants/api-keys/{ci_key_id}",
        headers={"X-API-Key": new_full_key},
    )
    assert del_resp.status_code == 204
    assert (
        await client.post(
            f"/api/v1/stores/{store_id}/csp/pr-check",
            headers=ci_headers,
            json={"base_policy": "default-src 'self'", "head_policy": "default-src 'self'"},
        )
    ).status_code == 401

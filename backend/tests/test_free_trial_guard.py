"""Tests for strict 1-free-audit anti-abuse guard (IP, GPU, device fingerprint, signed cookie)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import (
    db_session_dep,
    get_audit_pipeline,
    get_public_audit_guard,
    get_ssrf_guard,
    get_storage_client,
)
from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun
from app.main import create_app
from app.scanner.models import ScanStatus, StoreAuditResult
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.public_audit_guard import PublicAuditGuard
from app.services.storage import S3StorageClient
from app.services.trial_guard import TRIAL_COOKIE_NAME, normalize_client_ip
from tests.test_storage import FakeBotoS3Client


async def _public_dns_resolver(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


class QuickAuditor:
    def __init__(self, status_value: ScanStatus = ScanStatus.HEALTHY) -> None:
        self.status_value = status_value

    async def audit_store(self, store_url: str, **kwargs: Any) -> StoreAuditResult:
        domain = store_url.replace("https://", "").split("/")[0]
        return StoreAuditResult(
            store_url=store_url,
            store_domain=domain,
            status=self.status_value,
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            duration_ms=420,
        )


@pytest.fixture
async def trial_harness(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'trial.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    settings = Settings(
        environment="test",
        secret_key="super-secret-trial-test-key",
        frontend_url="http://localhost:3000",
        trusted_proxy_ips=["127.0.0.1"],
        public_audit_free_trial_limit=1,
        public_audit_free_trial_enabled=True,
        public_audit_dedup_ttl_seconds=900,
    )
    auditor = QuickAuditor()
    storage = S3StorageClient(settings=settings, boto_client=FakeBotoS3Client())
    pipeline = AuditPipeline(
        auditor=auditor,  # type: ignore[arg-type]
        storage=storage,
        ai_diagnostics=AIDiagnosticsService(settings=settings),
    )
    ssrf_guard = SSRFGuard(dns_resolver=_public_dns_resolver)
    audit_guard = PublicAuditGuard(settings=settings)

    app = create_app(settings=settings)
    app.state.db_session_factory = session_factory

    async def _override_session() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_session
    app.dependency_overrides[get_audit_pipeline] = lambda: pipeline
    app.dependency_overrides[get_ssrf_guard] = lambda: ssrf_guard
    app.dependency_overrides[get_public_audit_guard] = lambda: audit_guard
    app.dependency_overrides[get_storage_client] = lambda: storage

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield {
            "client": client,
            "session_factory": session_factory,
            "auditor": auditor,
        }

    await engine.dispose()


def test_normalize_client_ip_handles_loopback_and_ipv6_prefix() -> None:
    assert normalize_client_ip("::1") == "127.0.0.1"
    assert normalize_client_ip("::ffff:127.0.0.1") == "127.0.0.1"
    assert normalize_client_ip("2001:db8:85a3::8a2e:370:7334") == "2001:db8:85a3::/64"
    assert normalize_client_ip("2001:db8:85a3::ffff:1") == "2001:db8:85a3::/64"
    assert normalize_client_ip("82.64.12.5") == "82.64.12.5"


@pytest.mark.asyncio
async def test_free_trial_enforces_ip_gpu_device_and_cookie_signals(
    trial_harness: dict[str, Any],
) -> None:
    client: httpx.AsyncClient = trial_harness["client"]

    # 1. Fresh visitor has 1 remaining free audit
    before = await client.get(
        "/api/v1/public/trial-status",
        headers={
            "X-Forwarded-For": "203.0.113.10",
            "X-Device-Fingerprint": "fp-device-alpha-001",
            "X-Gpu-Fingerprint": "gpu-nvidia-rtx-4070-hash",
        },
    )
    assert before.status_code == 200
    assert before.json()["remaining_audits"] == 1
    assert before.json()["used"] is False

    # 2. First audit succeeds and issues signed HttpOnly trial cookie
    r1 = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.10"},
        json={
            "store_url": "https://first-shop.com",
            "device_fingerprint": "fp-device-alpha-001",
            "gpu_fingerprint": "gpu-nvidia-rtx-4070-hash",
        },
    )
    assert r1.status_code == 202
    first_token = r1.json()["public_token"]
    assert TRIAL_COOKIE_NAME in r1.cookies
    signed_cookie = r1.cookies[TRIAL_COOKIE_NAME]

    # 3. Trial status now reports 0 remaining & links back to existing report
    after = await client.get(
        "/api/v1/public/trial-status",
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert after.status_code == 200
    assert after.json()["used"] is True
    assert after.json()["remaining_audits"] == 0
    assert after.json()["existing_public_token"] == first_token
    assert after.json()["existing_store_domain"] == "first-shop.com"

    # 4. Same store within 15m returns existing deduplicated report (no accidental error)
    same_store = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.10"},
        json={"store_url": "https://first-shop.com"},
    )
    assert same_store.status_code == 202
    assert same_store.json()["deduplicated"] is True
    assert same_store.json()["public_token"] == first_token

    # 5. Bypass attempt A: Same IP, incognito (no cookies, no fingerprints), DIFFERENT store -> 402
    client.cookies.clear()
    blocked_ip = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.10"},
        json={"store_url": "https://second-shop.com"},
    )
    assert blocked_ip.status_code == 402
    assert blocked_ip.json()["error"] == "free_trial_exhausted"
    assert blocked_ip.json()["existing_public_token"] == first_token

    # 6. Bypass attempt B: VPN (new IP), incognito (no cookie), SAME GPU fingerprint -> 402
    blocked_gpu = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "198.51.100.77"},
        json={
            "store_url": "https://third-shop.com",
            "gpu_fingerprint": "gpu-nvidia-rtx-4070-hash",
        },
    )
    assert blocked_gpu.status_code == 402
    assert blocked_gpu.json()["error"] == "free_trial_exhausted"

    # 7. Bypass attempt C: VPN (new IP) + spoofed GPU, SAME device fingerprint -> 402
    blocked_fp = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "198.51.100.88"},
        json={
            "store_url": "https://fourth-shop.com",
            "device_fingerprint": "fp-device-alpha-001",
            "gpu_fingerprint": "gpu-spoofed-other",
        },
    )
    assert blocked_fp.status_code == 402
    assert blocked_fp.json()["error"] == "free_trial_exhausted"

    # 8. Bypass attempt D: VPN (new IP) + no fingerprints, SAME signed cookie -> 402
    client.cookies.set(TRIAL_COOKIE_NAME, signed_cookie)
    blocked_cookie = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "198.51.100.99"},
        json={"store_url": "https://fifth-shop.com"},
    )
    client.cookies.clear()
    assert blocked_cookie.status_code == 402
    assert blocked_cookie.json()["error"] == "free_trial_exhausted"

    # 9. Legitimate different visitor (different IP, GPU, device, no cookie) -> 202 OK
    other_user = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "192.0.2.55"},
        json={
            "store_url": "https://brand-new-visitor.com",
            "device_fingerprint": "fp-device-beta-002",
            "gpu_fingerprint": "gpu-apple-m3-hash",
        },
    )
    assert other_user.status_code == 202
    assert other_user.json()["store_domain"] == "brand-new-visitor.com"


@pytest.mark.asyncio
async def test_failed_error_audit_does_not_burn_free_trial_and_authenticated_tenant_bypasses(
    trial_harness: dict[str, Any],
) -> None:
    client: httpx.AsyncClient = trial_harness["client"]
    session_factory: async_sessionmaker[AsyncSession] = trial_harness["session_factory"]

    # First audit starts from IP 203.0.113.50
    r1 = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.50"},
        json={"store_url": "https://flaky-shop.com"},
    )
    assert r1.status_code == 202
    tok1 = r1.json()["public_token"]

    # Mark that run as status="error" (simulating technical scan failure)
    async with session_factory() as session:
        run_row = (
            await session.execute(select(AuditRun).where(AuditRun.public_token == tok1))
        ).scalar_one()
        run_row.status = ScanStatus.ERROR.value
        await session.commit()

    # Visitor still has 1 free audit available because the failed run didn't burn it
    status_resp = await client.get(
        "/api/v1/public/trial-status",
        headers={"X-Forwarded-For": "203.0.113.50"},
    )
    assert status_resp.status_code == 200
    assert status_resp.json()["remaining_audits"] == 1

    retry = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.50"},
        json={"store_url": "https://working-shop.com"},
    )
    assert retry.status_code == 202

    # A Free tenant CANNOT bypass the anonymous free-trial guard (prevents free-signup abuse)
    free_tenant = (
        await client.post(
            "/api/v1/tenants",
            json={"name": "Free User", "email": "free@merchant.test"},
        )
    ).json()
    free_resp = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.50", "X-API-Key": free_tenant["api_key"]},
        json={"store_url": "https://free-bypass-attempt.com"},
    )
    assert free_resp.status_code == 402
    assert free_resp.json()["error"] == "free_trial_exhausted"

    # Active paid subscriber (e.g. Professional) bypasses the anonymous trial block
    from app.db.models import PlanTier, SubscriptionStatus, Tenant

    async with session_factory() as session:
        t_row = (
            await session.execute(select(Tenant).where(Tenant.email == "free@merchant.test"))
        ).scalar_one()
        t_row.plan = PlanTier.PROFESSIONAL.value
        t_row.subscription_status = SubscriptionStatus.ACTIVE.value
        await session.commit()

    auth_resp = await client.post(
        "/api/v1/public/audit",
        headers={"X-Forwarded-For": "203.0.113.50", "X-API-Key": free_tenant["api_key"]},
        json={"store_url": "https://tenant-extra-shop.com"},
    )
    assert auth_resp.status_code == 202

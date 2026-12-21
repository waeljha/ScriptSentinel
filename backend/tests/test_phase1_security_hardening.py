"""Phase 1 security hardening tests: quotas, IP trust, tenant registration protection,
production SECRET_KEY fail-fast, async CSP alerts, URL ID collapsing, GitHub secret isolation,
and disabling synchronous wait=True in production.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from starlette.requests import Request

from app.api.deps import (
    db_session_dep,
    get_audit_pipeline,
    get_public_audit_guard,
    get_ssrf_guard,
    get_storage_client,
    get_team_alert_service,
)
from app.config import DEFAULT_DEV_SECRET_KEY, Settings
from app.db.base import Base
from app.db.csp_models import CspObservedPage
from app.db.models import (
    PLAN_MONTHLY_RUNS,
    AuditRun,
    PlanTier,
    RunTrigger,
)
from app.main import create_app
from app.scanner.models import ScanStatus, StoreAuditResult
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.csp_normalizer import parse_csp_payload
from app.services.github_pr_check import handle_github_pull_request_webhook
from app.services.public_audit_guard import PublicAuditGuard, extract_client_ip
from app.services.storage import S3StorageClient
from app.services.team_alerts import TeamAlertService
from tests.test_storage import FakeBotoS3Client


async def _public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


class _QuickAuditor:
    async def audit_store(self, store_url: str, **kwargs: Any) -> StoreAuditResult:
        domain = store_url.replace("https://", "").split("/")[0]
        return StoreAuditResult(
            store_url=store_url,
            store_domain=domain,
            status=ScanStatus.HEALTHY,
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            duration_ms=120,
        )


def _make_request(*, client_host: str, headers: dict[str, str], settings: Settings) -> Request:
    app = create_app(settings=settings)
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": raw_headers,
        "client": (client_host, 54321),
        "app": app,
    }
    return Request(scope)


def test_production_secret_key_fail_fast() -> None:
    """Production refuses default dev key or any secret shorter than 32 chars."""
    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(environment="production", secret_key=DEFAULT_DEV_SECRET_KEY)

    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(environment="production", secret_key="too-short-secret-key")

    strong = "prod-secret-" + ("x" * 32)
    cfg = Settings(environment="production", secret_key=strong)
    assert cfg.environment == "production"
    assert create_app(settings=cfg) is not None


def test_extract_client_ip_blocks_spoofing_from_untrusted_peers() -> None:
    """CF-Connecting-IP and X-Forwarded-For are ignored unless peer is in TRUSTED_PROXY_IPS."""
    untrusted_cfg = Settings(environment="test", trusted_proxy_ips=[])
    req_spoofed = _make_request(
        client_host="198.51.100.42",
        headers={
            "CF-Connecting-IP": "1.2.3.4",
            "X-Forwarded-For": "5.6.7.8, 9.10.11.12",
        },
        settings=untrusted_cfg,
    )
    assert extract_client_ip(req_spoofed) == "198.51.100.42"

    # Trusted exact IP
    trusted_exact_cfg = Settings(environment="test", trusted_proxy_ips=["10.0.0.5"])
    req_cf = _make_request(
        client_host="10.0.0.5",
        headers={"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "198.51.100.1"},
        settings=trusted_exact_cfg,
    )
    assert extract_client_ip(req_cf) == "203.0.113.9"

    # Trusted CIDR range
    trusted_cidr_cfg = Settings(environment="test", trusted_proxy_ips=["173.245.48.0/20"])
    req_xff = _make_request(
        client_host="173.245.48.19",
        headers={"X-Forwarded-For": "203.0.113.77, 173.245.48.19"},
        settings=trusted_cidr_cfg,
    )
    assert extract_client_ip(req_xff) == "203.0.113.77"

    # Non-matching peer even when CIDR is configured
    req_other = _make_request(
        client_host="203.0.113.200",
        headers={"X-Forwarded-For": "1.1.1.1"},
        settings=trusted_cidr_cfg,
    )
    assert extract_client_ip(req_other) == "203.0.113.200"


def test_csp_normalizer_collapses_numeric_and_uuid_ids_in_document_url() -> None:
    """Dynamic order/customer IDs in documentURL collapse to :id / :uuid to bound cardinality."""
    payload = json.dumps(
        {
            "csp-report": {
                "document-uri": "https://shop.example.com/orders/12345/status?token=secret",
                "effective-directive": "script-src",
                "blocked-uri": "https://cdn.evil.test/x.js",
                "disposition": "report",
            }
        }
    ).encode("utf-8")
    parsed = parse_csp_payload(payload)
    assert len(parsed.reports) == 1
    assert parsed.reports[0].document_path == "/orders/:id/status"
    assert parsed.reports[0].normalized_document_url == "https://shop.example.com/orders/:id/status"


@pytest.fixture
async def phase1_harness(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'p1.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    def _turnstile_handler(req: httpx.Request) -> httpx.Response:
        ok = "response=valid-turnstile" in req.content.decode("utf-8")
        return httpx.Response(200, json={"success": ok})

    settings = Settings(
        environment="test",
        secret_key="phase1-test-secret-key-at-least-32-chars",
        frontend_url="https://app.scriptsentinel.test",
        turnstile_secret_key="cf_secret_phase1",
        tenant_create_rate_limit_per_ip=3,
        public_audit_rate_limit_per_ip=2,
        public_audit_rate_limit_per_domain=5,
        public_audit_dedup_ttl_seconds=0,
        github_webhook_secret="legacy-global-secret-must-be-ignored",
    )
    guard = SSRFGuard(dns_resolver=_public_dns)
    audit_guard = PublicAuditGuard(
        settings=settings,
        http_transport=httpx.MockTransport(_turnstile_handler),
    )
    storage = S3StorageClient(settings=settings, boto_client=FakeBotoS3Client())
    pipeline = AuditPipeline(
        auditor=_QuickAuditor(),  # type: ignore[arg-type]
        storage=storage,
        ai_diagnostics=AIDiagnosticsService(settings=settings),
    )
    webhook_calls: list[str] = []

    def _slow_or_failing_webhook(req: httpx.Request) -> httpx.Response:
        webhook_calls.append(str(req.url))
        return httpx.Response(504, text="Gateway Timeout")

    alert_service = TeamAlertService(
        settings=settings,
        ssrf_guard=guard,
        http_transport=httpx.MockTransport(_slow_or_failing_webhook),
    )

    app = create_app(settings=settings)
    app.state.db_session_factory = session_factory

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: guard
    app.dependency_overrides[get_public_audit_guard] = lambda: audit_guard
    app.dependency_overrides[get_audit_pipeline] = lambda: pipeline
    app.dependency_overrides[get_storage_client] = lambda: storage
    app.dependency_overrides[get_team_alert_service] = lambda: alert_service

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        yield {
            "client": client,
            "settings": settings,
            "session_factory": session_factory,
            "guard": guard,
            "webhook_calls": webhook_calls,
        }

    await engine.dispose()


@pytest.mark.asyncio
async def test_tenant_registration_turnstile_rate_limit_and_no_email_enumeration(
    phase1_harness: dict[str, Any],
) -> None:
    client: AsyncClient = phase1_harness["client"]

    # Missing Turnstile token -> 403
    no_ts = await client.post(
        "/api/v1/tenants",
        json={"name": "Shop One", "email": "owner@shop1.test"},
    )
    assert no_ts.status_code == 403

    # Valid Turnstile -> 201
    ok1 = await client.post(
        "/api/v1/tenants",
        json={
            "name": "Shop One",
            "email": "owner@shop1.test",
            "turnstile_token": "valid-turnstile",
        },
    )
    assert ok1.status_code == 201

    # Duplicate email returns 409 WITHOUT echoing the email (prevents email enumeration)
    dup = await client.post(
        "/api/v1/tenants",
        json={
            "name": "Shop One Clone",
            "email": "owner@shop1.test",
            "turnstile_token": "valid-turnstile",
        },
    )
    assert dup.status_code == 409
    assert "owner@shop1.test" not in dup.json()["detail"]

    # 4th request from same IP exceeds tenant_create_rate_limit_per_ip=3 -> 429
    rl = await client.post(
        "/api/v1/tenants",
        json={
            "name": "Shop Four",
            "email": "owner4@shop.test",
            "turnstile_token": "valid-turnstile",
        },
    )
    assert rl.status_code == 429


@pytest.mark.asyncio
async def test_free_plan_quota_20_runs_and_public_audit_rate_limit_for_free_tenant(
    phase1_harness: dict[str, Any],
) -> None:
    client: AsyncClient = phase1_harness["client"]
    session_factory: async_sessionmaker[AsyncSession] = phase1_harness["session_factory"]

    assert PLAN_MONTHLY_RUNS[PlanTier.FREE] == 20

    tenant = (
        await client.post(
            "/api/v1/tenants",
            json={
                "name": "Free Tenant",
                "email": "free-quota@shop.test",
                "turnstile_token": "valid-turnstile",
            },
        )
    ).json()
    headers = {"X-API-Key": tenant["api_key"]}

    sub = (await client.get("/api/v1/billing/subscription", headers=headers)).json()
    assert sub["monthly_runs_limit"] == 20

    # Even authenticated as a Free tenant, public audit rate limit (2/IP) still triggers 429
    r1 = await client.post(
        "/api/v1/public/audit",
        headers=headers,
        json={"store_url": "https://shop-a.test", "turnstile_token": "valid-turnstile"},
    )
    assert r1.status_code == 202
    r2 = await client.post(
        "/api/v1/public/audit",
        headers=headers,
        json={"store_url": "https://shop-b.test", "turnstile_token": "valid-turnstile"},
    )
    assert r2.status_code == 202
    r3 = await client.post(
        "/api/v1/public/audit",
        headers=headers,
        json={"store_url": "https://shop-c.test", "turnstile_token": "valid-turnstile"},
    )
    assert r3.status_code == 429

    # Create store and insert 20 runs -> 21st store audit blocked with 429
    store = (
        await client.post(
            "/api/v1/stores",
            headers=headers,
            json={"name": "Free Shop", "url": "https://free-quota.test"},
        )
    ).json()
    now = datetime.now(UTC)
    async with session_factory() as session:
        for i in range(20):
            session.add(
                AuditRun(
                    store_id=uuid.UUID(store["id"]),
                    tenant_id=uuid.UUID(tenant["id"]),
                    public_token=f"free_tok_{i}_{uuid.uuid4().hex[:8]}",
                    trigger=RunTrigger.MANUAL.value,
                    store_url="https://free-quota.test/",
                    store_domain="free-quota.test",
                    status="healthy",
                    report_payload={},
                    started_at=now,
                    created_at=now,
                )
            )
        await session.commit()

    blocked = await client.post(
        f"/api/v1/stores/{store['id']}/audit",
        headers=headers,
        json={"wait": False},
    )
    assert blocked.status_code == 429


@pytest.mark.asyncio
async def test_csp_async_alerts_collapsed_pages_and_github_no_global_secret_fallback(
    phase1_harness: dict[str, Any],
) -> None:
    client: AsyncClient = phase1_harness["client"]
    session_factory: async_sessionmaker[AsyncSession] = phase1_harness["session_factory"]
    webhook_calls: list[str] = phase1_harness["webhook_calls"]

    tenant = (
        await client.post(
            "/api/v1/tenants",
            json={
                "name": "SecOps Co",
                "email": "secops@p1.test",
                "turnstile_token": "valid-turnstile",
            },
        )
    ).json()
    headers = {"X-API-Key": tenant["api_key"]}
    store = (
        await client.post(
            "/api/v1/stores",
            headers=headers,
            json={"name": "Shop P1", "url": "https://shop.p1.test"},
        )
    ).json()
    store_id = store["id"]

    # Add a failing webhook destination -> collector still returns 202 and offloads alert to background
    dest_resp = await client.post(
        f"/api/v1/stores/{store_id}/alert-destinations",
        headers=headers,
        json={
            "channel": "webhook",
            "name": "Flaky SIEM",
            "target_url": "https://siem.p1.test/hook",
            "min_occurrences": 1,
            "cooldown_minutes": 60,
        },
    )
    assert dest_resp.status_code == 201

    ov = (await client.get(f"/api/v1/stores/{store_id}/csp/overview", headers=headers)).json()
    token = ov["collector_url"].rsplit("/", 1)[-1]

    # Send two reports with different order IDs -> both collapse into ONE CspObservedPage `/orders/:id`
    for order_id in ("12345", "98765"):
        resp = await client.post(
            f"/api/v1/csp/collect/{token}",
            json={
                "csp-report": {
                    "document-uri": f"https://shop.p1.test/orders/{order_id}?email=a@b.co",
                    "effective-directive": "script-src",
                    "blocked-uri": "https://cdn.unknown.test/a.js",
                    "disposition": "report",
                }
            },
        )
        assert resp.status_code == 202

    assert len(webhook_calls) >= 1  # Background task ran cleanly despite 504 response

    async with session_factory() as session:
        pages = (
            (
                await session.execute(
                    select(CspObservedPage).where(CspObservedPage.store_id == uuid.UUID(store_id))
                )
            )
            .scalars()
            .all()
        )
        assert len(pages) == 1
        assert pages[0].normalized_url == "https://shop.p1.test/orders/:id"
        assert pages[0].violation_count == 2

    # GitHub integration configured WITHOUT a per-integration secret must reject webhook
    # even though settings.github_webhook_secret is set (no global secret fallback!).
    put_gh = await client.put(
        f"/api/v1/stores/{store_id}/github",
        headers=headers,
        json={
            "repository": "Acme/Shop-Repo",
            "default_branch": "main",
            "is_enabled": True,
        },
    )
    assert put_gh.status_code == 200
    assert put_gh.json()["has_webhook_secret"] is False

    gh_payload = json.dumps(
        {
            "action": "opened",
            "repository": {"full_name": "acme/shop-repo"},
            "pull_request": {"number": 7},
        }
    ).encode("utf-8")
    global_sig = (
        "sha256="
        + hmac.new(
            b"legacy-global-secret-must-be-ignored",
            gh_payload,
            hashlib.sha256,
        ).hexdigest()
    )
    async with session_factory() as session:
        code, body = await handle_github_pull_request_webhook(
            session,
            raw_body=gh_payload,
            payload=json.loads(gh_payload.decode("utf-8")),
            signature_header=global_sig,
            settings=phase1_harness["settings"],
            ssrf_guard=phase1_harness["guard"],
        )
    assert code == 401
    assert body["error"] == "invalid_github_signature"


@pytest.mark.asyncio
async def test_store_audit_forbids_wait_true_in_production(tmp_path: Path) -> None:
    """POST /api/v1/stores/{store_id}/audit rejects wait=True with 400 in production."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'prod.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    prod_settings = Settings(
        environment="production",
        secret_key="production-strong-secret-key-0123456789",
        frontend_url="https://app.scriptsentinel.io",
        taskiq_enabled=False,
    )
    storage = S3StorageClient(settings=prod_settings, boto_client=FakeBotoS3Client())
    pipeline = AuditPipeline(
        auditor=_QuickAuditor(),  # type: ignore[arg-type]
        storage=storage,
        ai_diagnostics=AIDiagnosticsService(settings=prod_settings),
    )
    app = create_app(settings=prod_settings)
    app.state.db_session_factory = session_factory

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: SSRFGuard(dns_resolver=_public_dns)
    app.dependency_overrides[get_audit_pipeline] = lambda: pipeline
    app.dependency_overrides[get_storage_client] = lambda: storage

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        tenant = (
            await client.post(
                "/api/v1/tenants",
                json={"name": "Prod Merchant", "email": "ops@prod-shop.io"},
            )
        ).json()
        headers = {"X-API-Key": tenant["api_key"]}
        store = (
            await client.post(
                "/api/v1/stores",
                headers=headers,
                json={"name": "Prod Shop", "url": "https://prod-shop.io"},
            )
        ).json()

        sync_resp = await client.post(
            f"/api/v1/stores/{store['id']}/audit",
            headers=headers,
            json={"wait": True},
        )
        assert sync_resp.status_code == 400

        async_resp = await client.post(
            f"/api/v1/stores/{store['id']}/audit",
            headers=headers,
            json={"wait": False},
        )
        assert async_resp.status_code == 202

    await engine.dispose()

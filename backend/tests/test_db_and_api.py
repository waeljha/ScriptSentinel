"""Integration tests for Alembic migrations, SQLAlchemy async persistence, AuditPipeline, and FastAPI endpoints."""

from __future__ import annotations

import io
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from alembic.config import Config as AlembicConfig
from PIL import Image, ImageDraw
from sqlalchemy import inspect
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from alembic import command
from app.api.deps import (
    db_session_dep,
    get_ai_diagnostics,
    get_audit_pipeline,
    get_public_audit_guard,
    get_ssrf_guard,
    get_storage_client,
)
from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun
from app.main import create_app
from app.scanner.models import (
    CapturedScript,
    CheckoutRedirectHop,
    DetectedIncident,
    FunnelStepName,
    FunnelStepResult,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
)
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import AIDiagnosticsService
from app.services.audit_pipeline import AuditPipeline
from app.services.public_audit_guard import PublicAuditGuard
from app.services.storage import S3StorageClient
from app.services.visual_diff import VisualComparator
from tests.test_storage import FakeBotoS3Client


def _write_test_png(path: Path, *, broken_overlay: bool = False) -> Path:
    img = Image.new("RGB", (240, 360), (248, 250, 252))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 240, 30], fill=(15, 23, 42))
    draw.rectangle([20, 60, 220, 220], fill=(203, 213, 225))
    draw.rectangle([20, 250, 220, 295], fill=(37, 99, 235))
    if broken_overlay:
        draw.rectangle([5, 35, 235, 350], fill=(220, 38, 38))
        draw.rectangle([30, 100, 210, 200], fill=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(buf.getvalue())
    return path


class StubAuditor:
    """Deterministic auditor returning pre-built StoreAuditResult payloads with real local files."""

    def __init__(self, tmp_path: Path) -> None:
        self._tmp_path = tmp_path
        self.calls: list[dict[str, Any]] = []
        self.next_result_factory: Any = None

    async def audit_store(
        self,
        store_url: str,
        *,
        viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        require_consensus: bool = False,
        keep_video_always: bool = False,
        **kwargs: Any,
    ) -> StoreAuditResult:
        self.calls.append(
            {
                "store_url": store_url,
                "require_consensus": require_consensus,
                "keep_video_always": keep_video_always,
            }
        )
        assert self.next_result_factory is not None
        return self.next_result_factory(
            store_url=store_url,
            run_dir=self._tmp_path / f"run_{uuid.uuid4().hex[:8]}",
            keep_video_always=keep_video_always,
        )


async def _public_dns_resolver(hostname: str, port: int) -> list[str]:
    if hostname in {"private-rebind.example", "internal.corp"}:
        return ["10.0.0.15"]
    return ["23.227.38.65"]  # Official Shopify public IP range


def _build_healthy_result(
    *,
    store_url: str,
    run_dir: Path,
    keep_video_always: bool,
    script_sha: str = "1" * 64,
    broken_visual: bool = False,
) -> StoreAuditResult:
    run_dir.mkdir(parents=True, exist_ok=True)
    mobile_shot = _write_test_png(run_dir / "mobile_checkout.png", broken_overlay=broken_visual)
    desktop_shot = _write_test_png(run_dir / "desktop_checkout.png", broken_overlay=broken_visual)
    mobile_video = run_dir / "mobile.webm"
    mobile_video.write_bytes(b"WEBM_MOBILE_DATA")

    script = CapturedScript(
        url="https://static.klaviyo.com/onsite/js/klaviyo.js?v=1",
        hostname="static.klaviyo.com",
        status_code=200,
        sha256=script_sha,
        size_bytes=4096,
        content_type="application/javascript",
        is_third_party=True,
        is_script_tag_2027=False,
        app_name="Klaviyo",
        app_category="Email & SMS Marketing",
        viewport=ViewportProfile.MOBILE,
    )

    return StoreAuditResult(
        store_url=store_url,
        store_domain="clean-shop.com",
        status=ScanStatus.HEALTHY,
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        duration_ms=1450,
        product_used_url="https://clean-shop.com/products/sneaker",
        scripts=[script],
        viewport_results=[
            ViewportScanResult(
                viewport=ViewportProfile.MOBILE,
                width=390,
                height=844,
                status=ScanStatus.HEALTHY,
                store_url=store_url,
                final_checkout_url="https://clean-shop.com/checkouts/cn/abc",
                checkout_redirect_chain=[
                    CheckoutRedirectHop(
                        url="https://clean-shop.com/checkouts/cn/abc",
                        hostname="clean-shop.com",
                        whitelisted=True,
                        reason="same_store_domain",
                        status_code=200,
                    )
                ],
                steps=[
                    FunnelStepResult(
                        step=FunnelStepName.CHECKOUT,
                        success=True,
                        url="https://clean-shop.com/checkouts/cn/abc",
                        duration_ms=500,
                        screenshot_path=str(mobile_shot),
                    )
                ],
                scripts=[script],
                video_path=str(mobile_video) if keep_video_always else None,
                video_deleted=not keep_video_always,
                duration_ms=700,
            ),
            ViewportScanResult(
                viewport=ViewportProfile.DESKTOP,
                width=1280,
                height=800,
                status=ScanStatus.HEALTHY,
                store_url=store_url,
                final_checkout_url="https://clean-shop.com/checkouts/cn/def",
                steps=[
                    FunnelStepResult(
                        step=FunnelStepName.CHECKOUT,
                        success=True,
                        url="https://clean-shop.com/checkouts/cn/def",
                        duration_ms=450,
                        screenshot_path=str(desktop_shot),
                    )
                ],
                scripts=[],
                video_path=None,
                video_deleted=True,
                duration_ms=750,
            ),
        ],
    )


def _build_hijacked_result(
    *,
    store_url: str,
    run_dir: Path,
    keep_video_always: bool,
) -> StoreAuditResult:
    run_dir.mkdir(parents=True, exist_ok=True)
    mobile_shot = _write_test_png(run_dir / "mobile_hijack.png", broken_overlay=True)
    mobile_video = run_dir / "mobile_hijack.webm"
    mobile_video.write_bytes(b"WEBM_HIJACK_PROOF")

    deprecated_script = CapturedScript(
        url="https://cdn.judge.me/widget.js?shop=demo-brand.myshopify.com",
        hostname="cdn.judge.me",
        status_code=200,
        sha256="d" * 64,
        size_bytes=8192,
        content_type="application/javascript",
        is_third_party=True,
        is_script_tag_2027=True,
        shop_param="demo-brand.myshopify.com",
        app_name="Judge.me",
        app_category="Product Reviews",
        migration_hint="Enable Judge.me Core Snippet App Embed.",
        viewport=ViewportProfile.MOBILE,
    )
    incident = DetectedIncident(
        incident_type=IncidentType.CHECKOUT_HIJACKING,
        severity=IncidentSeverity.CRITICAL,
        title="Checkout Hijacking detected on mobile",
        description="Redirected to unauthorized domain fake-checkout.top.",
        viewport=ViewportProfile.MOBILE,
        evidence={"hostname": "fake-checkout.top", "redirect_url": "https://fake-checkout.top/pay"},
    )
    return StoreAuditResult(
        store_url=store_url,
        store_domain="demo-brand.com",
        status=ScanStatus.INCIDENT_DETECTED,
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        duration_ms=2100,
        product_used_url="https://demo-brand.com/products/shirt",
        checkout_hijack_detected=True,
        scripts=[deprecated_script],
        deprecated_script_tags=[deprecated_script],
        incidents=[incident],
        viewport_results=[
            ViewportScanResult(
                viewport=ViewportProfile.MOBILE,
                width=390,
                height=844,
                status=ScanStatus.INCIDENT_DETECTED,
                store_url=store_url,
                final_checkout_url="https://fake-checkout.top/pay",
                checkout_hijack_detected=True,
                checkout_redirect_chain=[
                    CheckoutRedirectHop(
                        url="https://fake-checkout.top/pay",
                        hostname="fake-checkout.top",
                        whitelisted=False,
                        reason="unauthorized_external_domain",
                        status_code=302,
                    )
                ],
                steps=[
                    FunnelStepResult(
                        step=FunnelStepName.CHECKOUT,
                        success=False,
                        url="https://fake-checkout.top/pay",
                        duration_ms=800,
                        screenshot_path=str(mobile_shot),
                        error="Checkout redirected outside whitelist",
                    )
                ],
                scripts=[deprecated_script],
                incidents=[incident],
                video_path=str(mobile_video),
                video_deleted=False,
                duration_ms=2100,
            )
        ],
    )


def test_alembic_upgrade_and_downgrade_migrations(tmp_path: Path) -> None:
    """Verify the initial Alembic migration cleanly creates and drops all 5 tables."""
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = AlembicConfig(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(alembic_cfg, "head")

    import sqlite3

    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        run_cols = {
            row[1] for row in conn.execute("PRAGMA table_info('runs')").fetchall()
        }
    assert {
        "tenants",
        "stores",
        "runs",
        "script_snapshots",
        "incidents",
        "flows",
        "users",
        "user_sessions",
        "api_keys",
    }.issubset(tables)
    assert {"expires_at", "progress_step", "progress_percent", "partial_results"}.issubset(
        run_cols
    )

    command.downgrade(alembic_cfg, "base")
    with sqlite3.connect(db_file) as conn:
        remaining = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert "tenants" not in remaining
    assert "stores" not in remaining
    assert "flows" not in remaining

    # Upgrade again to confirm idempotency
    command.upgrade(alembic_cfg, "head")


@pytest.fixture
async def api_harness(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    """Provide an isolated FastAPI app with in-memory SQLite DB, fake S3, and stub auditor."""
    db_path = tmp_path / "test_api.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        tables = await conn.run_sync(lambda sync_conn: inspect(sync_conn).get_table_names())
        assert "stores" in tables

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    test_settings = Settings(
        environment="test",
        frontend_url="https://app.scriptsentinel.test",
        s3_bucket_name="scriptsentinel-test",
        s3_public_url="https://cdn.scriptsentinel.test/scriptsentinel-test",
        openai_api_key=None,
        anthropic_api_key=None,
        gemini_api_key=None,
    )
    fake_s3 = FakeBotoS3Client()
    storage = S3StorageClient(settings=test_settings, boto_client=fake_s3)
    ssrf_guard = SSRFGuard(dns_resolver=_public_dns_resolver)
    auditor = StubAuditor(tmp_path / "auditor_artifacts")
    ai_service = AIDiagnosticsService(settings=test_settings)

    async def _readiness_stub(store_url: str) -> dict[str, Any]:
        return {"store_url": store_url, "status": "test"}

    pipeline = AuditPipeline(
        auditor=auditor,  # type: ignore[arg-type]
        storage=storage,
        visual_comparator=VisualComparator(threshold=0.92),
        ai_diagnostics=ai_service,
        ai_readiness_scanner=_readiness_stub,
    )

    app = create_app(settings=test_settings)
    app.state.db_session_factory = session_factory
    app.state.storage_client = storage

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: ssrf_guard
    app.dependency_overrides[get_storage_client] = lambda: storage
    app.dependency_overrides[get_ai_diagnostics] = lambda: ai_service
    app.dependency_overrides[get_audit_pipeline] = lambda: pipeline

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield {
            "client": client,
            "auditor": auditor,
            "fake_s3": fake_s3,
            "storage": storage,
            "session_factory": session_factory,
            "app": app,
            "settings": test_settings,
        }

    await engine.dispose()


async def test_health_endpoints(api_harness: dict[str, Any]) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"


async def test_public_audit_enforces_strict_ssrf_before_execution(api_harness: dict[str, Any]) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    auditor: StubAuditor = api_harness["auditor"]

    blocked_urls = [
        "http://insecure-shop.com",
        "https://localhost/admin",
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://private-rebind.example/",
    ]
    for bad_url in blocked_urls:
        resp = await client.post("/api/v1/public/audit", json={"store_url": bad_url, "wait": True})
        assert resp.status_code == 422, f"Expected 422 for {bad_url}, got {resp.status_code}"
        assert resp.json()["error"] == "ssrf_blocked"

    assert len(auditor.calls) == 0


async def test_public_audit_full_flow_and_report_retrieval(api_harness: dict[str, Any]) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    auditor: StubAuditor = api_harness["auditor"]
    auditor.next_result_factory = _build_hijacked_result

    create_resp = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://demo-brand.com", "wait": True},
    )
    assert create_resp.status_code == 202
    created = create_resp.json()
    token = created["public_token"]
    # `wait=True` is strictly ignored on the public endpoint (always dispatched asynchronously)
    assert created["status"] == "pending"
    assert created["deduplicated"] is False
    assert created["expires_at"] is not None
    assert len(token) == 32  # secrets.token_urlsafe(24) -> 32 URL-safe chars (192 bits)
    assert created["store_domain"] == "demo-brand.com"
    assert created["report_url"] == f"https://app.scriptsentinel.test/audit/{token}"

    report_resp = await client.get(f"/api/v1/public/audit/{token}")
    assert report_resp.status_code == 200
    report = report_resp.json()
    assert report["checkout_hijack_detected"] is True
    assert report["deprecated_script_tags_count"] == 1
    assert len(report["deprecated_script_tags"]) == 1
    assert report["deprecated_script_tags"][0]["app_name"] == "Judge.me"
    assert urlparse(report["video_mobile_url"]).path.endswith(
        f"public/audits/{token}/video_mobile.webm"
    )
    assert "expires=900" in report["video_mobile_url"]
    assert urlparse(report["screenshot_mobile_url"]).path.endswith(
        f"public/audits/{token}/screenshot_mobile_final.png"
    )
    assert "expires=900" in report["screenshot_mobile_url"]
    assert len(report["incidents"]) == 1
    assert report["incidents"][0]["incident_type"] == "checkout_hijacking"
    assert report["ai_diagnosis"] is not None
    assert report["ai_diagnosis"]["provider"] == "deterministic_fallback"
    assert "fake-checkout.top" in report["ai_diagnosis"]["executive_summary"]

    # Unknown token returns 404
    missing = await client.get("/api/v1/public/audit/does-not-exist-token")
    assert missing.status_code == 404


async def test_public_audit_async_background_execution(api_harness: dict[str, Any]) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    auditor: StubAuditor = api_harness["auditor"]
    auditor.next_result_factory = _build_hijacked_result

    resp = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://demo-brand.com", "wait": False},
    )
    assert resp.status_code == 202
    token = resp.json()["public_token"]

    # ASGI transport executes BackgroundTasks before returning response
    report_resp = await client.get(f"/api/v1/public/audit/{token}")
    assert report_resp.status_code == 200
    assert report_resp.json()["status"] == "incident_detected"
    assert report_resp.json()["checkout_hijack_detected"] is True


async def test_stores_crud_quotas_tenant_isolation_and_multi_run_diffs(
    api_harness: dict[str, Any],
) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    auditor: StubAuditor = api_harness["auditor"]
    fake_s3: FakeBotoS3Client = api_harness["fake_s3"]

    # Unauthenticated request rejected
    unauth = await client.get("/api/v1/stores")
    assert unauth.status_code == 401

    # Create Tenant A (Starter plan: max 1 store, min interval 360 min)
    t_a_resp = await client.post(
        "/api/v1/tenants",
        json={"name": "Maison Lumiere", "email": "ops@maisonlumiere.fr", "plan": "starter"},
    )
    assert t_a_resp.status_code == 201
    tenant_a = t_a_resp.json()
    headers_a = {"X-API-Key": tenant_a["api_key"]}
    assert tenant_a["api_key"].startswith("ss_live_")
    assert tenant_a["max_stores"] == 1

    # Verify /tenants/me
    me = await client.get("/api/v1/tenants/me", headers=headers_a)
    assert me.status_code == 200
    assert me.json()["email"] == "ops@maisonlumiere.fr"

    # SSRF rejected on store creation
    bad_store = await client.post(
        "/api/v1/stores",
        headers=headers_a,
        json={"name": "Bad", "url": "https://10.0.0.1/"},
    )
    assert bad_store.status_code == 422

    # Create Store 1 (requested 15 min interval gets clamped to Starter's 360 min!)
    s1_resp = await client.post(
        "/api/v1/stores",
        headers=headers_a,
        json={
            "name": "Clean Shop FR",
            "url": "https://clean-shop.com",
            "check_interval_minutes": 15,
        },
    )
    assert s1_resp.status_code == 201
    store = s1_resp.json()
    store_id = store["id"]
    assert store["domain"] == "clean-shop.com"
    assert store["check_interval_minutes"] == 360

    # Starter quota enforced on 2nd store
    s2_resp = await client.post(
        "/api/v1/stores",
        headers=headers_a,
        json={"name": "Second Store", "url": "https://second-shop.com"},
    )
    assert s2_resp.status_code == 403

    # Tenant B cannot access or mutate Tenant A's store (zero cross-tenant IDOR)
    t_b_resp = await client.post(
        "/api/v1/tenants",
        json={"name": "Other Agency", "email": "admin@otheragency.io", "plan": "agency"},
    )
    headers_b = {"X-API-Key": t_b_resp.json()["api_key"]}
    assert (await client.get(f"/api/v1/stores/{store_id}", headers=headers_b)).status_code == 404
    assert (
        await client.patch(f"/api/v1/stores/{store_id}", headers=headers_b, json={"name": "Hacked"})
    ).status_code == 404
    assert (await client.delete(f"/api/v1/stores/{store_id}", headers=headers_b)).status_code == 404

    # Run 1 (Healthy): establishes visual SSIM baseline + SHA-256 baseline, zero AI, zero video upload
    auditor.next_result_factory = lambda **kw: _build_healthy_result(
        script_sha="1" * 64, broken_visual=False, **kw
    )
    run1_resp = await client.post(
        f"/api/v1/stores/{store_id}/audit",
        headers=headers_a,
        json={"wait": True},
    )
    assert run1_resp.status_code == 202
    run1_token = run1_resp.json()["public_token"]
    # Private store runs require owner authentication (unauthenticated callers receive 404)
    assert (await client.get(f"/api/v1/public/audit/{run1_token}")).status_code == 404
    run1_report = (
        await client.get(f"/api/v1/public/audit/{run1_token}", headers=headers_a)
    ).json()
    assert run1_report["status"] == "healthy"
    assert run1_report["ai_diagnosis"] is None
    assert run1_report["video_mobile_url"] is None
    assert f"baselines/{store_id}/baseline_mobile.png" in {k for _, k in fake_s3.objects}
    # Private store screenshots are stored under private/tenants/... (never public/) with private Cache-Control
    private_keys = [k for _, k in fake_s3.objects if k.startswith(f"private/tenants/{tenant_a['id']}/")]
    assert len(private_keys) >= 1
    assert fake_s3.objects[("scriptsentinel-test", private_keys[0])]["CacheControl"] == "private, no-store"

    # Run 2 (Same healthy store, but third-party script SHA-256 mutated + broken CSS visual overlay!)
    auditor.next_result_factory = lambda **kw: _build_healthy_result(
        script_sha="9" * 64, broken_visual=True, **kw
    )
    run2_resp = await client.post(
        f"/api/v1/stores/{store_id}/audit",
        headers=headers_a,
        json={"wait": True},
    )
    assert run2_resp.status_code == 202
    run2_token = run2_resp.json()["public_token"]
    run2_report = (
        await client.get(f"/api/v1/public/audit/{run2_token}", headers=headers_a)
    ).json()

    assert run2_report["status"] == "incident_detected"
    assert run2_report["visual_anomaly_detected"] is True
    assert run2_report["mobile_ssim_score"] < 0.92
    assert run2_report["diff_mobile_url"] is not None
    assert run2_report["ai_diagnosis"] is not None

    incident_types = {inc["incident_type"] for inc in run2_report["incidents"]}
    assert "script_hash_mutation" in incident_types
    assert "visual_regression" in incident_types

    # Verify /stores/{id}/runs and /stores/{id}/incidents + incident resolution
    runs_list = (await client.get(f"/api/v1/stores/{store_id}/runs", headers=headers_a)).json()
    assert len(runs_list) == 2

    incidents_list = (
        await client.get(f"/api/v1/stores/{store_id}/incidents?status=open", headers=headers_a)
    ).json()
    assert len(incidents_list) == 3  # 1 script_hash_mutation + 2 visual_regression (mobile+desktop)

    first_inc_id = incidents_list[0]["id"]
    resolved = await client.patch(
        f"/api/v1/stores/{store_id}/incidents/{first_inc_id}",
        headers=headers_a,
        json={"status": "resolved"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"
    assert resolved.json()["resolved_at"] is not None

    # Update store & verify list reflects updated open_incidents_count
    patched = await client.patch(
        f"/api/v1/stores/{store_id}",
        headers=headers_a,
        json={"name": "Clean Shop France", "is_active": False},
    )
    assert patched.status_code == 200
    assert patched.json()["name"] == "Clean Shop France"
    assert patched.json()["is_active"] is False
    assert patched.json()["open_incidents_count"] == 2

    # Isolated state (/password) raises zero incidents and zero AI calls
    auditor.next_result_factory = lambda store_url, **kw: StoreAuditResult(
        store_url=store_url,
        store_domain="clean-shop.com",
        status=ScanStatus.PASSWORD_PROTECTED,
        finished_at=datetime.now(UTC),
    )
    pwd_run = await client.post(
        f"/api/v1/stores/{store_id}/audit",
        headers=headers_a,
        json={"wait": True},
    )
    assert pwd_run.status_code == 202
    pwd_report = (
        await client.get(
            f"/api/v1/public/audit/{pwd_run.json()['public_token']}",
            headers=headers_a,
        )
    ).json()
    assert pwd_report["status"] == "password_protected"
    assert pwd_report["incidents"] == []
    assert pwd_report["ai_diagnosis"] is None

    # Delete store cascades cleanly
    deleted = await client.delete(f"/api/v1/stores/{store_id}", headers=headers_a)
    assert deleted.status_code == 204
    listed_after = (await client.get("/api/v1/stores", headers=headers_a)).json()
    assert listed_after["total"] == 0


async def test_public_audit_deduplication_rate_limit_turnstile_ttl_and_anti_idor(
    api_harness: dict[str, Any],
    tmp_path: Path,
) -> None:
    client: httpx.AsyncClient = api_harness["client"]
    auditor: StubAuditor = api_harness["auditor"]
    session_factory: async_sessionmaker[AsyncSession] = api_harness["session_factory"]
    app = api_harness["app"]
    auditor.next_result_factory = _build_hijacked_result

    # 1. 15-minute deduplication returns existing run without spawning a second Chromium scan
    r1 = await client.post("/api/v1/public/audit", json={"store_url": "https://dedup-shop.com"})
    assert r1.status_code == 202
    assert r1.json()["deduplicated"] is False
    calls_after_first = len(auditor.calls)

    r2 = await client.post("/api/v1/public/audit", json={"store_url": "https://dedup-shop.com"})
    assert r2.status_code == 202
    assert r2.json()["deduplicated"] is True
    assert r2.json()["public_token"] == r1.json()["public_token"]
    assert len(auditor.calls) == calls_after_first

    # 2. Expired public audit (TTL 7 days exceeded) returns 410 Gone
    expired_token = r1.json()["public_token"]
    async with session_factory() as session:
        from sqlalchemy import select

        run_row = (
            await session.execute(select(AuditRun).where(AuditRun.public_token == expired_token))
        ).scalar_one()
        run_row.expires_at = datetime.now(UTC) - timedelta(minutes=5)
        await session.commit()

    gone_resp = await client.get(f"/api/v1/public/audit/{expired_token}")
    assert gone_resp.status_code == 410

    # 3. Rate-limiting per IP and Turnstile verification
    def _turnstile_mock(req: httpx.Request) -> httpx.Response:
        body_str = req.content.decode("utf-8")
        ok = "response=valid-cf-token" in body_str
        return httpx.Response(200, json={"success": ok})

    strict_settings = Settings(
        environment="test",
        frontend_url="https://app.scriptsentinel.test",
        turnstile_secret_key="cf_secret_key_test",
        public_audit_rate_limit_per_ip=2,
        public_audit_rate_limit_per_domain=1,
        public_audit_dedup_ttl_seconds=0,
    )
    strict_guard = PublicAuditGuard(
        settings=strict_settings,
        http_transport=httpx.MockTransport(_turnstile_mock),
    )
    app.dependency_overrides[get_public_audit_guard] = lambda: strict_guard

    # Missing Turnstile token -> 403
    no_cf = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://cf-shop-1.com"},
    )
    assert no_cf.status_code == 403

    # Invalid Turnstile token -> 403
    bad_cf = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://cf-shop-1.com", "turnstile_token": "forged-token"},
    )
    assert bad_cf.status_code == 403

    # Valid Turnstile token -> 202 (1st request for domain & IP)
    ok_cf_1 = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://cf-shop-1.com", "turnstile_token": "valid-cf-token"},
    )
    assert ok_cf_1.status_code == 202

    # 2nd request on SAME domain -> 429 domain rate limit (limit=1)
    dom_limited = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://cf-shop-1.com", "turnstile_token": "valid-cf-token"},
    )
    assert dom_limited.status_code == 429

    # 3rd request from SAME IP on different domain -> 429 IP rate limit (limit=2, already at 2)
    ip_limited = await client.post(
        "/api/v1/public/audit",
        json={"store_url": "https://cf-shop-2.com", "turnstile_token": "valid-cf-token"},
    )
    assert ip_limited.status_code == 429

    # 4. Cross-tenant anti-IDOR on runs, public token with foreign API key, and signed artifacts
    t1 = (
        await client.post(
            "/api/v1/tenants",
            json={
                "name": "Tenant One",
                "email": "t1@idor.test",
                "plan": "agency",
                "turnstile_token": "valid-cf-token",
            },
        )
    ).json()
    t2 = (
        await client.post(
            "/api/v1/tenants",
            json={
                "name": "Tenant Two",
                "email": "t2@idor.test",
                "plan": "agency",
                "turnstile_token": "valid-cf-token",
            },
        )
    ).json()
    h1 = {"X-API-Key": t1["api_key"]}
    h2 = {"X-API-Key": t2["api_key"]}

    s_t1 = (
        await client.post(
            "/api/v1/stores",
            headers=h1,
            json={"name": "T1 Store", "url": "https://t1-private.com"},
        )
    ).json()
    run_t1 = (
        await client.post(
            f"/api/v1/stores/{s_t1['id']}/audit",
            headers=h1,
            json={"wait": True},
        )
    ).json()

    # Owner Tenant 1 can fetch run report & signed artifact URL
    own_run = await client.get(
        f"/api/v1/stores/{s_t1['id']}/runs/{run_t1['run_id']}",
        headers=h1,
    )
    assert own_run.status_code == 200
    own_art = await client.get(
        f"/api/v1/artifacts/stores/{s_t1['id']}/runs/{run_t1['run_id']}/video_mobile",
        headers=h1,
    )
    assert own_art.status_code == 200
    assert "expires=900" in own_art.json()["url"]

    # Tenant 2 is strictly blocked (404) across every run, incident, and artifact route
    assert (
        await client.get(
            f"/api/v1/stores/{s_t1['id']}/runs/{run_t1['run_id']}",
            headers=h2,
        )
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/stores/{s_t1['id']}/runs",
            headers=h2,
        )
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/stores/{s_t1['id']}/incidents",
            headers=h2,
        )
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/artifacts/stores/{s_t1['id']}/runs/{run_t1['run_id']}/video_mobile",
            headers=h2,
        )
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/public/audit/{run_t1['public_token']}",
            headers=h2,
        )
    ).status_code == 404

    # Unauthenticated access to private store run via public token is strictly blocked (404)
    assert (
        await client.get(f"/api/v1/public/audit/{run_t1['public_token']}")
    ).status_code == 404

    # Local artifact signature tampering is rejected with 403
    bad_sig_art = await client.get(
        f"/api/v1/artifacts/public/audits/{run_t1['public_token']}/video_mobile.webm?exp_ts=9999999999&sig=deadbeef"
    )
    assert bad_sig_art.status_code == 403

    # Private local artifact route rejects unsigned requests with 403
    unsigned_private = await client.get(
        f"/api/v1/artifacts/private/private/tenants/{t1['id']}/stores/{s_t1['id']}/runs/{run_t1['run_id']}/video_mobile.webm"
    )
    assert unsigned_private.status_code == 403

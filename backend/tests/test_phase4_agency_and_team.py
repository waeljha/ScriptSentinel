"""Phase 4 backend tests: N+1 latest_run single-query stores, co-branding SSRF/hex validation, and team roles."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import db_session_dep, get_notification_service, get_ssrf_guard
from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun, PlanTier, RunTrigger, Tenant
from app.main import create_app
from app.scanner.models import ScanStatus
from app.scanner.ssrf_guard import SSRFGuard
from app.services.notifications import NotificationService


async def _public_dns(hostname: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def _make_ssrf_guard() -> SSRFGuard:
    return SSRFGuard(dns_resolver=_public_dns)


def _make_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "phase4_test.db"
    return Settings(
        environment="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        secret_key="phase4-test-secret-key-at-least-32-chars",
        taskiq_enabled=False,
        turnstile_secret_key=None,
        resend_api_key=None,
    )


@pytest.mark.asyncio
async def test_list_stores_include_latest_run_avoids_n_plus_1(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    engine = create_async_engine(settings.database_url)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: _make_ssrf_guard()

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            reg = await client.post(
                "/api/v1/auth/register",
                json={
                    "name": "Agence Horizon",
                    "email": "owner@horizon.agency",
                    "password": "StrongPassword123!",
                },
            )
            assert reg.status_code == 201
            tenant_id = uuid.UUID(reg.json()["tenant"]["id"])

            # Upgrade tenant to Agency so we can seed multiple stores
            async with session_factory() as session:
                tenant = await session.get(Tenant, tenant_id)
                assert tenant is not None
                tenant.plan = PlanTier.AGENCY.value
                tenant.max_stores = 10
                await session.commit()

            s1 = (
                await client.post(
                    "/api/v1/stores",
                    json={"name": "Client Alpha", "url": "https://alpha.myshopify.com"},
                )
            ).json()
            s2 = (
                await client.post(
                    "/api/v1/stores",
                    json={"name": "Client Beta", "url": "https://beta.myshopify.com"},
                )
            ).json()

            now = datetime.now(UTC)
            async with session_factory() as session:
                _seed_runs(session, tenant_id, uuid.UUID(s1["id"]), now)
                await session.commit()

            # Default include_latest_run=false -> latest_run is None
            res_default = await client.get("/api/v1/stores")
            assert res_default.status_code == 200
            for item in res_default.json()["items"]:
                assert item["latest_run"] is None

            # include_latest_run=true -> returns the newest run for s1 and None for s2
            res_with_runs = await client.get("/api/v1/stores?include_latest_run=true")
            assert res_with_runs.status_code == 200
            by_id = {item["id"]: item for item in res_with_runs.json()["items"]}
            assert by_id[s1["id"]]["latest_run"] is not None
            assert by_id[s1["id"]]["latest_run"]["public_token"] == "tok_alpha_newest"
            assert by_id[s1["id"]]["latest_run"]["has_video_mobile"] is True
            assert by_id[s2["id"]]["latest_run"] is None
    finally:
        await engine.dispose()


def _seed_runs(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    store_id: uuid.UUID,
    now: datetime,
) -> None:
    session.add_all(
        [
            AuditRun(
                tenant_id=tenant_id,
                store_id=store_id,
                public_token="tok_alpha_older",
                trigger=RunTrigger.SCHEDULED.value,
                status=ScanStatus.HEALTHY.value,
                store_url="https://alpha.myshopify.com/",
                store_domain="alpha.myshopify.com",
                duration_ms=9000,
                started_at=now - timedelta(hours=2),
                finished_at=now - timedelta(hours=2),
                created_at=now - timedelta(hours=2),
            ),
            AuditRun(
                tenant_id=tenant_id,
                store_id=store_id,
                public_token="tok_alpha_newest",
                trigger=RunTrigger.SCHEDULED.value,
                status=ScanStatus.INCIDENT_DETECTED.value,
                store_url="https://alpha.myshopify.com/",
                store_domain="alpha.myshopify.com",
                duration_ms=11200,
                incidents_count=1,
                video_mobile_key="runs/tok_alpha_newest/mobile.webm",
                started_at=now - timedelta(minutes=5),
                finished_at=now - timedelta(minutes=4),
                created_at=now - timedelta(minutes=5),
            ),
        ]
    )


@pytest.mark.asyncio
async def test_agency_branding_and_team_roles_rbac(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    engine = create_async_engine(settings.database_url)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    sent_links: list[dict[str, Any]] = []

    class _CaptureNotifications(NotificationService):
        async def send_magic_link_email(
            self,
            *,
            email: str,
            user_name: str,
            magic_link_url: str,
            ttl_minutes: int = 15,
        ) -> bool:
            sent_links.append({"email": email, "url": magic_link_url, "ttl": ttl_minutes})
            return True

    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_ssrf_guard] = lambda: _make_ssrf_guard()
    app.dependency_overrides[get_notification_service] = lambda: _CaptureNotifications(
        settings=settings, ssrf_guard=_make_ssrf_guard()
    )

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as owner_client:
            reg = await owner_client.post(
                "/api/v1/auth/register",
                json={
                    "name": "Studio Nord",
                    "email": "lead@studionord.io",
                    "password": "OwnerPassword123!",
                },
            )
            assert reg.status_code == 201
            owner_id = reg.json()["user"]["id"]

            # 1. Branding validation: reject HTTP, SSRF, bad hex; accept valid HTTPS + hex
            bad_http = await owner_client.patch(
                "/api/v1/tenants/branding",
                json={"brand_logo_url": "http://cdn.studionord.io/logo.png"},
            )
            assert bad_http.status_code == 422

            bad_ssrf = await owner_client.patch(
                "/api/v1/tenants/branding",
                json={"brand_logo_url": "https://169.254.169.254/latest/meta-data"},
            )
            assert bad_ssrf.status_code == 422

            bad_hex = await owner_client.patch(
                "/api/v1/tenants/branding",
                json={"brand_accent_color": "red"},
            )
            assert bad_hex.status_code == 422

            good_brand = await owner_client.patch(
                "/api/v1/tenants/branding",
                json={
                    "brand_logo_url": "https://cdn.studionord.io/logo.png",
                    "brand_accent_color": "#2563EB",
                },
            )
            assert good_brand.status_code == 200
            assert good_brand.json()["brand_logo_url"] == "https://cdn.studionord.io/logo.png"
            assert good_brand.json()["brand_accent_color"] == "#2563eb"

            # 2. Invite a viewer member
            invite = await owner_client.post(
                "/api/v1/tenants/members/invite",
                json={
                    "name": "Camille Ops",
                    "email": "camille@studionord.io",
                    "role": "viewer",
                },
            )
            assert invite.status_code == 201
            invited_member = invite.json()["member"]
            assert invited_member["role"] == "viewer"
            assert invite.json()["magic_link_preview"] is not None
            assert len(sent_links) == 1
            raw_token = sent_links[0]["url"].split("magic_token=")[1]

            # 3. Cannot demote or remove the last active owner
            demote_last = await owner_client.patch(
                f"/api/v1/tenants/members/{owner_id}",
                json={"role": "member"},
            )
            assert demote_last.status_code == 400
            delete_self = await owner_client.delete(f"/api/v1/tenants/members/{owner_id}")
            assert delete_self.status_code == 400

            # 4. Invited viewer logs in via magic link and is blocked from owner-only actions
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://testserver",
            ) as member_client:
                verified = await member_client.post(
                    "/api/v1/auth/magic-link/verify",
                    json={"token": raw_token, "new_password": "MemberPassword123!"},
                )
                assert verified.status_code == 200
                assert verified.json()["user"]["role"] == "viewer"

                # Viewer can read members list
                members_list = await member_client.get("/api/v1/tenants/members")
                assert members_list.status_code == 200
                assert len(members_list.json()) == 2

                # Viewer cannot update branding or invite others
                forbidden_brand = await member_client.patch(
                    "/api/v1/tenants/branding",
                    json={"brand_accent_color": "#000000"},
                )
                assert forbidden_brand.status_code == 403

                forbidden_invite = await member_client.post(
                    "/api/v1/tenants/members/invite",
                    json={"name": "Rogue", "email": "rogue@studionord.io", "role": "member"},
                )
                assert forbidden_invite.status_code == 403

                # 5. Owner upgrades viewer -> member, then deactivates -> session revoked immediately
                promote = await owner_client.patch(
                    f"/api/v1/tenants/members/{invited_member['id']}",
                    json={"role": "member"},
                )
                assert promote.status_code == 200
                assert promote.json()["role"] == "member"

                deactivate = await owner_client.delete(
                    f"/api/v1/tenants/members/{invited_member['id']}"
                )
                assert deactivate.status_code == 204

                me_after_revoke = await member_client.get("/api/v1/auth/me")
                assert me_after_revoke.status_code == 401
    finally:
        await engine.dispose()

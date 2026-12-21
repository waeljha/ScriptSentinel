"""Unit tests for the S3 / Cloudflare R2 storage client."""

from __future__ import annotations

import io
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from botocore.exceptions import ClientError

from app.config import Settings
from app.main import create_app
from app.services.storage import (
    S3StorageClient,
    StorageError,
    build_private_video_key,
    build_public_diff_key,
    build_public_screenshot_key,
    build_public_video_key,
    build_store_baseline_key,
)


class FakeBotoS3Client:
    """Minimal in-memory S3 API surface matching boto3 client semantics."""

    def __init__(self) -> None:
        self.buckets: set[str] = set()
        self.objects: dict[tuple[str, str], dict[str, Any]] = {}

    def head_bucket(self, *, Bucket: str) -> dict[str, Any]:
        if Bucket not in self.buckets:
            raise ClientError(
                {"Error": {"Code": "404", "Message": "Not Found"}},
                "HeadBucket",
            )
        return {}

    def create_bucket(self, *, Bucket: str) -> dict[str, Any]:
        self.buckets.add(Bucket)
        return {}

    def put_object(
        self,
        *,
        Bucket: str,
        Key: str,
        Body: bytes,
        ContentType: str,
        CacheControl: str,
    ) -> dict[str, Any]:
        self.buckets.add(Bucket)
        self.objects[(Bucket, Key)] = {
            "Body": Body,
            "ContentType": ContentType,
            "CacheControl": CacheControl,
        }
        return {"ETag": '"etag-test-123"'}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        entry = self.objects.get((Bucket, Key))
        if entry is None:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": "The specified key does not exist."}},
                "GetObject",
            )
        return {"Body": io.BytesIO(entry["Body"]), "ContentType": entry["ContentType"]}

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise ClientError(
                {"Error": {"Code": "404", "Message": "Not Found"}},
                "HeadObject",
            )
        return {}

    def delete_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        self.objects.pop((Bucket, Key), None)
        return {}

    def generate_presigned_url(
        self,
        *,
        ClientMethod: str,
        Params: dict[str, str],
        ExpiresIn: int,
    ) -> str:
        return (
            f"https://r2.example.test/{Params['Bucket']}/{Params['Key']}"
            f"?method={ClientMethod}&expires={ExpiresIn}"
        )


def _make_storage() -> tuple[S3StorageClient, FakeBotoS3Client]:
    fake = FakeBotoS3Client()
    settings = Settings(
        s3_bucket_name="scriptsentinel-test",
        s3_public_url="https://cdn.scriptsentinel.test/scriptsentinel-test/",
    )
    return S3StorageClient(settings=settings, boto_client=fake), fake


async def test_ensure_bucket_creates_missing_bucket() -> None:
    storage, fake = _make_storage()
    assert "scriptsentinel-test" not in fake.buckets
    await storage.ensure_bucket()
    assert "scriptsentinel-test" in fake.buckets
    # Idempotent second call
    await storage.ensure_bucket()


async def test_upload_download_exists_and_delete_bytes() -> None:
    storage, _ = _make_storage()
    key = build_public_diff_key("tok_abc123", "mobile")
    assert key == "public/audits/tok_abc123/diff_mobile.png"

    stored = await storage.upload_bytes(key, b"\x89PNG\r\n\x1a\npayload", content_type="image/png")
    assert stored.key == key
    assert stored.size_bytes == 15
    assert stored.etag == "etag-test-123"
    assert stored.public_url == f"https://cdn.scriptsentinel.test/scriptsentinel-test/{key}"

    assert await storage.exists(key) is True
    assert await storage.download_bytes(key) == b"\x89PNG\r\n\x1a\npayload"

    assert await storage.delete_object(key) is True
    assert await storage.exists(key) is False
    assert await storage.download_bytes(key) is None


async def test_upload_file_detects_webm_and_png_content_types(tmp_path: Path) -> None:
    storage, fake = _make_storage()
    webm = tmp_path / "recording.webm"
    webm.write_bytes(b"WEBM_MOCK_STREAM")

    key = build_public_video_key("tok_video", "desktop")
    stored = await storage.upload_file(key, webm)
    assert stored.content_type == "video/webm"
    assert fake.objects[("scriptsentinel-test", key)]["ContentType"] == "video/webm"

    shot = tmp_path / "shot.png"
    shot.write_bytes(b"PNG_DATA")
    shot_key = build_public_screenshot_key("tok_video", "desktop", "checkout")
    stored_shot = await storage.upload_file(shot_key, shot)
    assert stored_shot.content_type == "image/png"


async def test_upload_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    storage, _ = _make_storage()
    with pytest.raises(FileNotFoundError):
        await storage.upload_file("public/missing.webm", tmp_path / "does_not_exist.webm")


async def test_presigned_url_and_baseline_key() -> None:
    storage, _ = _make_storage()
    store_id = uuid.uuid4()
    key = build_store_baseline_key(store_id, "mobile")
    assert key == f"baselines/{store_id}/baseline_mobile.png"

    signed = await storage.generate_presigned_url(key, expires_in=900)
    assert key in signed
    assert "expires=900" in signed


async def test_local_storage_backend_and_public_artifacts_endpoint(tmp_path: Path) -> None:
    local_dir = tmp_path / "local_artifacts"
    settings = Settings(
        storage_backend="local",
        local_storage_dir=local_dir,
        s3_public_url="/api/v1/artifacts",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'art_test.db').as_posix()}",
    )
    storage = S3StorageClient(settings=settings)
    await storage.ensure_bucket()
    assert local_dir.is_dir()

    public_key = build_public_video_key("tok_local_1", "mobile")
    stored = await storage.upload_bytes(public_key, b"WEBM_LOCAL_DATA", content_type="video/webm")
    assert stored.public_url == f"/api/v1/artifacts/{public_key}"
    assert await storage.exists(public_key) is True
    assert await storage.download_bytes(public_key) == b"WEBM_LOCAL_DATA"

    # Private baseline stored outside public/ must NEVER be served by /api/v1/artifacts/public/
    private_key = build_store_baseline_key(uuid.uuid4(), "mobile")
    await storage.upload_bytes(private_key, b"PRIVATE_BASELINE", content_type="image/png")

    # Path traversal is rejected by S3StorageClient
    with pytest.raises(StorageError):
        await storage.upload_bytes("../escape.txt", b"bad")

    app = create_app(settings=settings)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get(stored.public_url)
        assert resp.status_code == 200
        assert resp.content == b"WEBM_LOCAL_DATA"
        assert "video/webm" in resp.headers["content-type"]

        traversal = await client.get("/api/v1/artifacts/public/../../baselines/secret.png")
        assert traversal.status_code == 404

        # Private tenant video requires a valid HMAC signature and rejects unsigned/tampered URLs
        priv_video_key = build_private_video_key(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), "mobile")
        await storage.upload_bytes(priv_video_key, b"WEBM_PRIVATE_PROOF", content_type="video/webm")
        unsigned_resp = await client.get(f"/api/v1/artifacts/private/{priv_video_key}")
        assert unsigned_resp.status_code == 403

        signed_priv_url = await storage.generate_presigned_url(priv_video_key, expires_in=900)
        assert signed_priv_url.startswith(f"/api/v1/artifacts/private/{priv_video_key}?")
        signed_resp = await client.get(signed_priv_url)
        assert signed_resp.status_code == 200
        assert signed_resp.content == b"WEBM_PRIVATE_PROOF"
        assert signed_resp.headers["cache-control"] == "private, no-store"

    assert await storage.delete_object(public_key) is True
    assert await storage.exists(public_key) is False


async def test_local_public_artifact_supports_ss_session_cookie_rotated_api_keys_and_tenant_isolation(
    tmp_path: Path,
) -> None:
    """Owner accesses tenant-owned local artifact via `ss_session` cookie OR rotated/scoped `full` API key; others get 404."""
    from collections.abc import AsyncIterator
    from datetime import UTC, datetime

    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.api.deps import SESSION_COOKIE_NAME, db_session_dep, get_storage_client
    from app.api.security import generate_api_key
    from app.db.base import Base
    from app.db.models import AuditRun, PlanTier, RunTrigger, Tenant

    local_dir = tmp_path / "local_auth_artifacts"
    db_path = tmp_path / "art_auth.db"
    settings = Settings(
        environment="test",
        storage_backend="local",
        local_storage_dir=local_dir,
        s3_public_url="/api/v1/artifacts",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
    )
    engine = create_async_engine(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    storage = S3StorageClient(settings=settings)
    await storage.ensure_bucket()

    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[db_session_dep] = _override_db
    app.dependency_overrides[get_storage_client] = lambda: storage

    token_owner = "tok_owner_run_001"
    token_legacy = "tok_legacy_run_002"
    shot_owner_key = build_public_screenshot_key(token_owner, "mobile", "home")
    shot_legacy_key = build_public_screenshot_key(token_legacy, "mobile", "home")
    await storage.upload_bytes(shot_owner_key, b"PNG_OWNER_SHOT", content_type="image/png")
    await storage.upload_bytes(shot_legacy_key, b"PNG_LEGACY_SHOT", content_type="image/png")
    owner_url = f"/api/v1/artifacts/{shot_owner_key}"
    legacy_url = f"/api/v1/artifacts/{shot_legacy_key}"

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Register Owner Tenant (sets HttpOnly `ss_session` cookie)
            reg_owner = await client.post(
                "/api/v1/auth/register",
                json={
                    "name": "Owner Agency",
                    "email": "owner-artifacts@example.com",
                    "password": "StrongPassword!2026",
                },
            )
            assert reg_owner.status_code == 201
            owner_tenant_id = uuid.UUID(reg_owner.json()["tenant"]["id"])
            owner_cookie = reg_owner.cookies.get(SESSION_COOKIE_NAME)
            assert owner_cookie

            # Seed a tenant-owned AuditRun + a legacy tenant without `api_keys` row
            legacy_raw_key, legacy_prefix, legacy_hash = generate_api_key()
            now = datetime.now(UTC)
            async with session_factory() as session:
                legacy_tenant = Tenant(
                    name="Legacy Tenant",
                    email="legacy-artifacts@example.com",
                    api_key_hash=legacy_hash,
                    api_key_prefix=legacy_prefix,
                    plan=PlanTier.STARTER.value,
                    is_active=True,
                )
                session.add(legacy_tenant)
                await session.flush()

                session.add(
                    AuditRun(
                        tenant_id=owner_tenant_id,
                        public_token=token_owner,
                        trigger=RunTrigger.MANUAL.value,
                        store_url="https://owner-shop.example.com/",
                        store_domain="owner-shop.example.com",
                        status="healthy",
                        screenshot_mobile_key=shot_owner_key,
                        created_at=now,
                    )
                )
                session.add(
                    AuditRun(
                        tenant_id=legacy_tenant.id,
                        public_token=token_legacy,
                        trigger=RunTrigger.MANUAL.value,
                        store_url="https://legacy-shop.example.com/",
                        store_domain="legacy-shop.example.com",
                        status="healthy",
                        screenshot_mobile_key=shot_legacy_key,
                        created_at=now,
                    )
                )
                await session.commit()

            # 2. Anonymous caller (fresh client without cookie or X-API-Key) -> 404
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as anon:
                anon_resp = await anon.get(owner_url)
                assert anon_resp.status_code == 404

                # 3. Owner connected via HttpOnly `ss_session` cookie ONLY -> 200 OK
                owner_cookie_hdr = {"Cookie": f"{SESSION_COOKIE_NAME}={owner_cookie}"}
                cookie_resp = await anon.get(owner_url, headers=owner_cookie_hdr)
                assert cookie_resp.status_code == 200
                assert cookie_resp.content == b"PNG_OWNER_SHOT"

                # 4. Rotate primary API key + create secondary `full` key & `ci:pr_check` key
                rot_resp = await anon.post(
                    "/api/v1/tenants/api-keys/rotate",
                    headers=owner_cookie_hdr,
                )
                assert rot_resp.status_code == 200
                rotated_key_1 = rot_resp.json()["api_key"]

                rot_resp_2 = await anon.post(
                    "/api/v1/tenants/api-keys/rotate",
                    headers=owner_cookie_hdr,
                )
                assert rot_resp_2.status_code == 200
                rotated_key_2 = rot_resp_2.json()["api_key"]

                sec_key_resp = await anon.post(
                    "/api/v1/tenants/api-keys",
                    headers=owner_cookie_hdr,
                    json={"name": "Secondary Full Key", "scopes": ["full"]},
                )
                assert sec_key_resp.status_code == 201
                secondary_full_key = sec_key_resp.json()["api_key"]

                ci_key_resp = await anon.post(
                    "/api/v1/tenants/api-keys",
                    headers=owner_cookie_hdr,
                    json={"name": "CI Key", "scopes": ["ci:pr_check"]},
                )
                assert ci_key_resp.status_code == 201
                ci_only_key = ci_key_resp.json()["api_key"]

                # Active rotated key + secondary `full` key in `api_keys` table -> 200 OK
                r_active = await anon.get(owner_url, headers={"X-API-Key": rotated_key_2})
                assert r_active.status_code == 200
                assert r_active.content == b"PNG_OWNER_SHOT"

                r_secondary = await anon.get(owner_url, headers={"X-API-Key": secondary_full_key})
                assert r_secondary.status_code == 200
                assert r_secondary.content == b"PNG_OWNER_SHOT"

                # Revoked pre-rotation key -> 401; `ci:pr_check`-restricted key -> 403
                r_revoked = await anon.get(owner_url, headers={"X-API-Key": rotated_key_1})
                assert r_revoked.status_code == 401

                r_ci = await anon.get(owner_url, headers={"X-API-Key": ci_only_key})
                assert r_ci.status_code == 403

                # Legacy `Tenant.api_key_hash` fallback -> 200 OK on legacy run, 404 on owner's run
                r_legacy_ok = await anon.get(legacy_url, headers={"X-API-Key": legacy_raw_key})
                assert r_legacy_ok.status_code == 200
                assert r_legacy_ok.content == b"PNG_LEGACY_SHOT"

                r_cross_key = await anon.get(owner_url, headers={"X-API-Key": legacy_raw_key})
                assert r_cross_key.status_code == 404

                # 5. Another tenant via `ss_session` cookie -> 404 Not Found
                reg_other = await anon.post(
                    "/api/v1/auth/register",
                    json={
                        "name": "Other Tenant",
                        "email": "other-artifacts@example.com",
                        "password": "StrongPassword!2026",
                    },
                )
                assert reg_other.status_code == 201
                other_cookie = reg_other.cookies.get(SESSION_COOKIE_NAME)
                assert other_cookie
                r_other_cookie = await anon.get(
                    owner_url,
                    headers={"Cookie": f"{SESSION_COOKIE_NAME}={other_cookie}"},
                )
                assert r_other_cookie.status_code == 404
    finally:
        await engine.dispose()

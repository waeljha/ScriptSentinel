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

    assert await storage.delete_object(public_key) is True
    assert await storage.exists(public_key) is False

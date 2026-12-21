"""Private S3-compatible object storage client for MinIO (local) and Cloudflare R2 (production).

Security invariant:
- The R2 / MinIO bucket is strictly PRIVATE (zero anonymous public reads).
- Public free-audit artifacts live under `public/audits/{token}/...` and are served exclusively via
  short-lived presigned URLs (15 min TTL, 7-day retention).
- Tenant-owned monitored store artifacts live under
  `private/tenants/{tenant_id}/stores/{store_id}/runs/{run_id}/...` and `baselines/{store_id}/...`
  and are only ever exposed through authenticated tenant-scoped short-lived presigned URLs.
"""

from __future__ import annotations

import asyncio
import mimetypes
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import boto3
import structlog
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.api.security import sign_local_artifact_key
from app.config import Settings, get_settings

logger = structlog.get_logger(__name__)

CONTENT_TYPE_BY_SUFFIX: dict[str, str] = {
    ".webm": "video/webm",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".json": "application/json",
}


class StorageError(RuntimeError):
    """Raised when an S3/R2 storage operation fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    """Metadata returned after uploading an artifact to S3/R2."""

    key: str
    bucket: str
    content_type: str
    size_bytes: int
    public_url: str
    etag: str | None = None


def build_public_video_key(public_token: str, viewport: str) -> str:
    """Return canonical S3 key for a public WebM audit recording."""
    return f"public/audits/{public_token}/video_{viewport}.webm"


def build_public_screenshot_key(public_token: str, viewport: str, step: str = "final") -> str:
    """Return canonical S3 key for a public audit screenshot."""
    return f"public/audits/{public_token}/screenshot_{viewport}_{step}.png"


def build_public_diff_key(public_token: str, viewport: str) -> str:
    """Return canonical S3 key for an annotated SSIM diff PNG."""
    return f"public/audits/{public_token}/diff_{viewport}.png"


def build_private_video_key(
    tenant_id: uuid.UUID | str,
    store_id: uuid.UUID | str,
    run_id: uuid.UUID | str,
    viewport: str,
) -> str:
    """Return canonical private R2 key for a tenant-owned store run WebM recording."""
    return f"private/tenants/{tenant_id}/stores/{store_id}/runs/{run_id}/video_{viewport}.webm"


def build_private_screenshot_key(
    tenant_id: uuid.UUID | str,
    store_id: uuid.UUID | str,
    run_id: uuid.UUID | str,
    viewport: str,
    step: str = "final",
) -> str:
    """Return canonical private R2 key for a tenant-owned store run screenshot."""
    return f"private/tenants/{tenant_id}/stores/{store_id}/runs/{run_id}/screenshot_{viewport}_{step}.png"


def build_private_diff_key(
    tenant_id: uuid.UUID | str,
    store_id: uuid.UUID | str,
    run_id: uuid.UUID | str,
    viewport: str,
) -> str:
    """Return canonical private R2 key for a tenant-owned SSIM diff PNG."""
    return f"private/tenants/{tenant_id}/stores/{store_id}/runs/{run_id}/diff_{viewport}.png"


def build_store_baseline_key(store_id: uuid.UUID | str, viewport: str) -> str:
    """Return canonical S3 key for a monitored store's visual SSIM baseline screenshot."""
    return f"baselines/{store_id}/baseline_{viewport}.png"


def _guess_content_type(path: Path, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    suffix = path.suffix.lower()
    if suffix in CONTENT_TYPE_BY_SUFFIX:
        return CONTENT_TYPE_BY_SUFFIX[suffix]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def _is_not_found_error(exc: ClientError) -> bool:
    code = str(exc.response.get("Error", {}).get("Code", ""))
    status_code = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return code in {"404", "NoSuchKey", "NotFound", "NoSuchBucket"} or status_code == 404


class S3StorageClient:
    """Async wrapper over boto3 S3 client supporting MinIO, Cloudflare R2, and local disk mode."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        boto_client: Any | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._bucket = self._settings.s3_bucket_name
        self._public_base_url = self._settings.s3_public_url.rstrip("/")
        self._use_local = (
            self._settings.storage_backend == "local" and boto_client is None
        )
        self._local_root = Path(self._settings.local_storage_dir).resolve()
        self._client = (
            None
            if self._use_local
            else (
                boto_client
                or boto3.client(
                    "s3",
                    endpoint_url=self._settings.s3_endpoint_url,
                    aws_access_key_id=self._settings.s3_access_key_id,
                    aws_secret_access_key=self._settings.s3_secret_access_key,
                    region_name=self._settings.s3_region,
                    config=Config(
                        signature_version="s3v4",
                        s3={"addressing_style": "path"},
                        connect_timeout=5,
                        read_timeout=30,
                        retries={"max_attempts": 3, "mode": "standard"},
                    ),
                )
            )
        )

    def _resolve_local_path(self, clean_key: str) -> Path:
        """Resolve an object key inside `local_storage_dir`, blocking path traversal."""
        if not clean_key or "\\" in clean_key:
            raise StorageError(f"Invalid object key: '{clean_key}'")
        candidate = (self._local_root / clean_key).resolve()
        if candidate == self._local_root or not candidate.is_relative_to(self._local_root):
            raise StorageError(f"Unsafe object key outside storage root: '{clean_key}'")
        return candidate

    @property
    def bucket(self) -> str:
        return self._bucket

    def get_public_url(self, key: str) -> str:
        """Build the direct public URL (R2 custom domain or MinIO public path) for a key."""
        clean_key = key.lstrip("/")
        return f"{self._public_base_url}/{clean_key}"

    async def ensure_bucket(self) -> None:
        """Verify the configured bucket exists, creating it if missing."""
        if self._use_local:
            await asyncio.to_thread(self._local_root.mkdir, parents=True, exist_ok=True)
            return

        client = self._client
        assert client is not None

        def _ensure() -> None:
            try:
                client.head_bucket(Bucket=self._bucket)
            except ClientError as exc:
                if not _is_not_found_error(exc):
                    raise StorageError(f"Failed checking bucket '{self._bucket}': {exc}") from exc
                client.create_bucket(Bucket=self._bucket)
            except BotoCoreError as exc:
                raise StorageError(f"S3 error checking bucket '{self._bucket}': {exc}") from exc

        await asyncio.to_thread(_ensure)

    async def upload_bytes(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        cache_control: str = "private, no-store",
    ) -> StoredObject:
        """Upload raw bytes to S3/R2 (or local storage directory) under the specified object key."""
        clean_key = key.lstrip("/")

        if self._use_local:
            target = self._resolve_local_path(clean_key)

            def _write_local() -> str:
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    return uuid.uuid5(uuid.NAMESPACE_URL, f"{clean_key}:{len(data)}").hex
                except OSError as exc:
                    raise StorageError(
                        f"Failed writing local object '{clean_key}': {exc}"
                    ) from exc

            local_etag = await asyncio.to_thread(_write_local)
            return StoredObject(
                key=clean_key,
                bucket=self._bucket,
                content_type=content_type,
                size_bytes=len(data),
                public_url=self.get_public_url(clean_key),
                etag=local_etag,
            )

        client = self._client
        assert client is not None

        def _put() -> dict[str, Any]:
            try:
                return client.put_object(
                    Bucket=self._bucket,
                    Key=clean_key,
                    Body=data,
                    ContentType=content_type,
                    CacheControl=cache_control,
                )
            except (ClientError, BotoCoreError) as exc:
                raise StorageError(f"Failed uploading object '{clean_key}': {exc}") from exc

        resp = await asyncio.to_thread(_put)
        etag = resp.get("ETag")
        if isinstance(etag, str):
            etag = etag.strip('"')

        return StoredObject(
            key=clean_key,
            bucket=self._bucket,
            content_type=content_type,
            size_bytes=len(data),
            public_url=self.get_public_url(clean_key),
            etag=etag,
        )

    async def upload_file(
        self,
        key: str,
        local_path: Path | str,
        *,
        content_type: str | None = None,
        cache_control: str = "private, no-store",
    ) -> StoredObject:
        """Read a local file and upload it to S3/R2."""
        path = Path(local_path)
        if not path.is_file():
            raise FileNotFoundError(f"Local artifact not found: {path}")

        data = await asyncio.to_thread(path.read_bytes)
        resolved_ct = _guess_content_type(path, content_type)
        return await self.upload_bytes(
            key,
            data,
            content_type=resolved_ct,
            cache_control=cache_control,
        )

    async def download_bytes(self, key: str) -> bytes | None:
        """Download an object's bytes, returning None if the key does not exist."""
        clean_key = key.lstrip("/")

        if self._use_local:
            target = self._resolve_local_path(clean_key)

            def _read_local() -> bytes | None:
                if not target.is_file():
                    return None
                try:
                    return target.read_bytes()
                except OSError as exc:
                    raise StorageError(
                        f"Failed reading local object '{clean_key}': {exc}"
                    ) from exc

            return await asyncio.to_thread(_read_local)

        client = self._client
        assert client is not None

        def _get() -> bytes | None:
            try:
                resp = client.get_object(Bucket=self._bucket, Key=clean_key)
                body = resp["Body"]
                try:
                    return bytes(body.read())
                finally:
                    body.close()
            except ClientError as exc:
                if _is_not_found_error(exc):
                    return None
                raise StorageError(f"Failed downloading object '{clean_key}': {exc}") from exc
            except BotoCoreError as exc:
                raise StorageError(f"S3 error downloading object '{clean_key}': {exc}") from exc

        return await asyncio.to_thread(_get)

    async def delete_object(self, key: str) -> bool:
        """Delete an object from S3/R2. Returns True if deleted or absent."""
        clean_key = key.lstrip("/")

        if self._use_local:
            target = self._resolve_local_path(clean_key)

            def _delete_local() -> bool:
                try:
                    if target.is_file():
                        target.unlink()
                    return True
                except OSError as exc:
                    raise StorageError(
                        f"Failed deleting local object '{clean_key}': {exc}"
                    ) from exc

            return await asyncio.to_thread(_delete_local)

        client = self._client
        assert client is not None

        def _delete() -> bool:
            try:
                client.delete_object(Bucket=self._bucket, Key=clean_key)
                return True
            except ClientError as exc:
                if _is_not_found_error(exc):
                    return True
                raise StorageError(f"Failed deleting object '{clean_key}': {exc}") from exc
            except BotoCoreError as exc:
                raise StorageError(f"S3 error deleting object '{clean_key}': {exc}") from exc

        return await asyncio.to_thread(_delete)

    async def exists(self, key: str) -> bool:
        """Return True if the object key exists in the bucket."""
        clean_key = key.lstrip("/")

        if self._use_local:
            target = self._resolve_local_path(clean_key)
            return await asyncio.to_thread(target.is_file)

        client = self._client
        assert client is not None

        def _head() -> bool:
            try:
                client.head_object(Bucket=self._bucket, Key=clean_key)
                return True
            except ClientError as exc:
                if _is_not_found_error(exc):
                    return False
                raise StorageError(f"Failed checking object '{clean_key}': {exc}") from exc
            except BotoCoreError as exc:
                raise StorageError(f"S3 error checking object '{clean_key}': {exc}") from exc

        return await asyncio.to_thread(_head)

    async def generate_presigned_url(
        self, key: str, *, expires_in: int | None = None
    ) -> str:
        """Generate a short-lived signed GET URL (default 15m TTL) for R2/S3 or local disk."""
        clean_key = key.lstrip("/")
        ttl = expires_in if expires_in is not None else self._settings.signed_artifact_ttl_seconds

        if self._use_local:
            exp_ts = int(time.time()) + ttl
            sig = sign_local_artifact_key(
                clean_key,
                secret_key=self._settings.secret_key,
                expires_at_ts=exp_ts,
            )
            if clean_key.startswith("public/"):
                base_url = self.get_public_url(clean_key)
            else:
                base_url = f"{self._public_base_url}/private/{clean_key}"
            return f"{base_url}?expires={ttl}&exp_ts={exp_ts}&sig={sig}"

        client = self._client
        assert client is not None

        def _sign() -> str:
            try:
                return str(
                    client.generate_presigned_url(
                        ClientMethod="get_object",
                        Params={"Bucket": self._bucket, "Key": clean_key},
                        ExpiresIn=ttl,
                    )
                )
            except (ClientError, BotoCoreError) as exc:
                raise StorageError(f"Failed signing URL for '{clean_key}': {exc}") from exc

        return await asyncio.to_thread(_sign)

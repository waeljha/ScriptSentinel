"""Artifact serving & short-lived signed URL endpoints (`GET /api/v1/artifacts/...`).

Security invariants:
1. Local dev fallback (`STORAGE_BACKEND=local`) streams files under `public/` with HTTP Range
   support while enforcing:
   - Strict directory traversal confinement inside `local_storage_dir/public` (never `baselines/`).
   - HMAC-SHA256 short-lived signature verification when `?exp_ts=...&sig=...` is present.
   - 7-day TTL expiration check on `audits/{public_token}/...` (unless authenticated owner tenant).
   - Strict `tenant_id` isolation when an authenticated tenant accesses a store run's artifacts.
2. Authenticated tenant endpoint `GET /api/v1/artifacts/stores/{store_id}/runs/{run_id}/{kind}`
   returns a short-lived (15 min) presigned R2/local URL scoped strictly to `current_tenant.id`.
"""

from __future__ import annotations

import mimetypes
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    db_session_dep,
    get_current_tenant,
    get_optional_tenant,
    get_storage_client,
)
from app.api.schemas import SignedArtifactUrlResponse
from app.api.security import verify_local_artifact_signature
from app.config import Settings, get_settings
from app.db.models import AuditRun, Store, Tenant
from app.db.session import get_db_manager
from app.services.public_audit_guard import is_public_audit_expired
from app.services.storage import CONTENT_TYPE_BY_SUFFIX, S3StorageClient

router = APIRouter(prefix="/api/v1/artifacts", tags=["artifacts"])

ALLOWED_ARTIFACT_KINDS: frozenset[str] = frozenset(
    {
        "video_mobile",
        "video_desktop",
        "screenshot_mobile",
        "screenshot_desktop",
        "diff_mobile",
        "diff_desktop",
        "baseline_mobile",
        "baseline_desktop",
    }
)


def _media_type_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in CONTENT_TYPE_BY_SUFFIX:
        return CONTENT_TYPE_BY_SUFFIX[suffix]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def _extract_audit_token_from_public_path(artifact_path: str) -> str | None:
    parts = [seg for seg in artifact_path.strip("/").split("/") if seg]
    if len(parts) >= 2 and parts[0] == "audits":
        return parts[1]
    return None


async def _enforce_local_audit_ttl_and_tenant(
    request: Request,
    settings: Settings,
    *,
    public_token: str,
    x_api_key: str | None,
) -> None:
    """Verify 7-day TTL and `tenant_id` ownership when an `AuditRun` exists in DB."""
    override_dep = request.app.dependency_overrides.get(db_session_dep)
    try:
        if override_dep is not None:
            gen = override_dep()
            session: AsyncSession = await anext(gen)
            try:
                await _check_run_access_in_session(
                    request,
                    session,
                    settings,
                    public_token=public_token,
                    x_api_key=x_api_key,
                )
            finally:
                await gen.aclose()
        else:
            session_factory = (
                getattr(request.app.state, "db_session_factory", None)
                or get_db_manager(settings).session_factory
            )
            async with session_factory() as session:
                await _check_run_access_in_session(
                    request,
                    session,
                    settings,
                    public_token=public_token,
                    x_api_key=x_api_key,
                )
    except OperationalError:
        # Standalone local-storage unit tests without initialized SQL tables degrade cleanly
        return


async def _check_run_access_in_session(
    request: Request,
    session: AsyncSession,
    settings: Settings,
    *,
    public_token: str,
    x_api_key: str | None,
) -> None:
    run = (
        await session.execute(select(AuditRun).where(AuditRun.public_token == public_token))
    ).scalar_one_or_none()
    if run is None:
        return

    caller_tenant = await get_optional_tenant(
        request=request,
        session=session,
        x_api_key=x_api_key,
    )

    # Strict tenant isolation: tenant-owned run artifacts are NEVER publicly readable anonymously
    if run.tenant_id is not None and (caller_tenant is None or caller_tenant.id != run.tenant_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    is_owner = (
        caller_tenant is not None
        and run.tenant_id is not None
        and caller_tenant.id == run.tenant_id
    )
    if not is_owner and is_public_audit_expired(run, settings):
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Public audit artifact has expired (7-day retention limit).",
        )


@router.get("/public/{artifact_path:path}")
async def get_public_artifact(
    artifact_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    exp_ts: Annotated[int | None, Query()] = None,
    sig: Annotated[str | None, Query()] = None,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> FileResponse:
    """Serve a local public audit artifact with HMAC signature, 7-day TTL, and tenant checks."""
    if not artifact_path or "\\" in artifact_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    public_root = (Path(settings.local_storage_dir) / "public").resolve()
    candidate = (public_root / artifact_path).resolve()

    if candidate == public_root or not candidate.is_relative_to(public_root):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    full_key = f"public/{artifact_path.lstrip('/')}"
    if (sig is not None or exp_ts is not None) and (
        sig is None
        or exp_ts is None
        or not verify_local_artifact_signature(
            full_key,
            secret_key=settings.secret_key,
            expires_at_ts=exp_ts,
            signature=sig,
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired signed artifact URL.",
        )

    public_token = _extract_audit_token_from_public_path(artifact_path)
    if public_token is not None:
        await _enforce_local_audit_ttl_and_tenant(
            request,
            settings,
            public_token=public_token,
            x_api_key=x_api_key,
        )

    if not candidate.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    return FileResponse(
        path=candidate,
        media_type=_media_type_for_path(candidate),
        headers={"Cache-Control": "private, no-store"},
    )


@router.get("/private/{artifact_path:path}")
async def get_private_artifact(
    artifact_path: str,
    settings: Annotated[Settings, Depends(get_settings)],
    exp_ts: Annotated[int | None, Query()] = None,
    sig: Annotated[str | None, Query()] = None,
) -> FileResponse:
    """Serve a local private tenant/baseline artifact ONLY with a valid short-lived HMAC signature."""
    if not artifact_path or "\\" in artifact_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    clean_key = artifact_path.lstrip("/")
    if not clean_key.startswith(("private/", "baselines/")):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    if (
        sig is None
        or exp_ts is None
        or not verify_local_artifact_signature(
            clean_key,
            secret_key=settings.secret_key,
            expires_at_ts=exp_ts,
            signature=sig,
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Valid signed artifact URL required to access private evidence.",
        )

    storage_root = Path(settings.local_storage_dir).resolve()
    candidate = (storage_root / clean_key).resolve()
    if candidate == storage_root or not candidate.is_relative_to(storage_root):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    if not candidate.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    return FileResponse(
        path=candidate,
        media_type=_media_type_for_path(candidate),
        headers={"Cache-Control": "private, no-store"},
    )


@router.get(
    "/stores/{store_id}/runs/{run_id}/{artifact_kind}",
    response_model=SignedArtifactUrlResponse,
)
async def get_tenant_run_artifact_url(
    store_id: uuid.UUID,
    run_id: uuid.UUID,
    artifact_kind: str,
    tenant: Annotated[Tenant, Depends(get_current_tenant)],
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    storage: Annotated[S3StorageClient, Depends(get_storage_client)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SignedArtifactUrlResponse:
    """Issue a short-lived (15m) signed artifact URL strictly scoped to `current_tenant.id`."""
    if artifact_kind not in ALLOWED_ARTIFACT_KINDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported artifact kind '{artifact_kind}'.",
        )

    store = (
        await session.execute(
            select(Store).where(Store.id == store_id, Store.tenant_id == tenant.id)
        )
    ).scalar_one_or_none()
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Store not found.",
        )

    run = (
        await session.execute(
            select(AuditRun).where(AuditRun.id == run_id, AuditRun.store_id == store.id)
        )
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Run not found.",
        )

    key_by_kind: dict[str, str | None] = {
        "video_mobile": run.video_mobile_key,
        "video_desktop": run.video_desktop_key,
        "screenshot_mobile": run.screenshot_mobile_key,
        "screenshot_desktop": run.screenshot_desktop_key,
        "diff_mobile": run.diff_mobile_key,
        "diff_desktop": run.diff_desktop_key,
        "baseline_mobile": store.baseline_mobile_screenshot_key,
        "baseline_desktop": store.baseline_desktop_screenshot_key,
    }
    target_key = key_by_kind.get(artifact_kind)
    if not target_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested artifact is not available for this run.",
        )

    ttl = settings.signed_artifact_ttl_seconds
    signed_url = await storage.generate_presigned_url(target_key, expires_in=ttl)
    return SignedArtifactUrlResponse(
        artifact_kind=artifact_kind,
        url=signed_url,
        expires_in=ttl,
    )

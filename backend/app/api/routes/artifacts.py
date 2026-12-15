"""Local public artifact serving endpoint (`GET /api/v1/artifacts/public/{artifact_path:path}`).

Used when `STORAGE_BACKEND=local` (zero-Docker local development) so WebM recordings,
viewport screenshots, and SSIM diff heatmaps stream directly with HTTP Range support.
Strictly scoped to the `public/` prefix inside `local_storage_dir` to prevent directory
traversal or exposure of private `baselines/` objects.
"""

from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse

from app.config import Settings, get_settings
from app.services.storage import CONTENT_TYPE_BY_SUFFIX

router = APIRouter(prefix="/api/v1/artifacts", tags=["artifacts"])


def _media_type_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in CONTENT_TYPE_BY_SUFFIX:
        return CONTENT_TYPE_BY_SUFFIX[suffix]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


@router.get("/public/{artifact_path:path}")
async def get_public_artifact(
    artifact_path: str,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve a public audit artifact (WebM video, screenshot, or SSIM diff) from local storage."""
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

    if not candidate.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found.",
        )

    return FileResponse(
        path=candidate,
        media_type=_media_type_for_path(candidate),
        headers={"Cache-Control": "public, max-age=86400"},
    )

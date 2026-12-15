"""Health & readiness endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import db_session_dep
from app.api.schemas import HealthResponse
from app.config import Settings, get_settings

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
@router.get("/api/v1/health", response_model=HealthResponse)
async def health_check(
    session: Annotated[AsyncSession, Depends(db_session_dep)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthResponse:
    """Verify API liveness and database connectivity."""
    db_status = "ok"
    try:
        await session.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError):
        db_status = "unreachable"

    return HealthResponse(
        status="ok" if db_status == "ok" else "degraded",
        environment=settings.environment,
        database=db_status,
        timestamp=datetime.now(UTC),
    )

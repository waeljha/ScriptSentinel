"""Tests for live public audit progress persistence aligned on `ai_readiness.py`."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from app.api.routes.public_audit import build_audit_report_response
from app.config import Settings
from app.db.base import Base
from app.db.models import AuditRun, RunTrigger
from app.scanner.ai_readiness import LLMS_REMEDIATION_HINT
from app.scanner.models import (
    CheckoutFlowRecipe,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
)
from app.services.audit_pipeline import AuditPipeline
from app.services.storage import S3StorageClient
from app.worker.tasks import execute_run_by_id


class BlockingAuditor:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def audit_store(
        self,
        store_url: str,
        *,
        viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        require_consensus: bool = False,
        keep_video_always: bool = False,
        progress_hook: Any = None,
        **kwargs: Any,
    ) -> StoreAuditResult:
        assert progress_hook is not None
        await progress_hook("mobile_scan", 30)
        self.started.set()
        await self.release.wait()
        await progress_hook("desktop_scan", 65)
        await progress_hook("analysis", 85)
        return StoreAuditResult(
            store_url=store_url,
            store_domain="shop.example",
            status=ScanStatus.HEALTHY,
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
        )


async def _immediate_ai_readiness(_store_url: str) -> dict[str, Any]:
    return {
        "robots_txt_status": 200,
        "robots_bots": {
            "GPTBot": "allowed",
            "OAI-SearchBot": "disallowed",
            "PerplexityBot": "unspecified",
            "Google-Extended": "allowed",
        },
        "llms_txt_status": 404,
        "llms_txt_remediation_hint": LLMS_REMEDIATION_HINT,
        "structured_data": {
            "Product": True,
            "Offer": True,
            "AggregateRating": False,
            "BreadcrumbList": True,
        },
        "dawn_os2_structured_data": True,
        "mobile_ttfb_ms": 312,
    }


@pytest.mark.asyncio
async def test_ai_readiness_and_progress_persisted_in_columns_during_mobile_scan(
    tmp_path: Path,
) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'progress.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    run_id = uuid.uuid4()
    async with session_factory() as session:
        session.add(
            AuditRun(
                id=run_id,
                store_id=None,
                tenant_id=None,
                public_token="public-progress-token",
                trigger=RunTrigger.PUBLIC_AUDIT.value,
                store_url="https://shop.example/",
                store_domain="shop.example",
                status="pending",
                progress_step="queued",
                progress_percent=5,
                partial_results={},
                report_payload={},
                started_at=datetime.now(UTC),
                created_at=datetime.now(UTC),
            )
        )
        await session.commit()

    settings = Settings(
        environment="test",
        storage_backend="local",
        local_storage_dir=tmp_path / "storage",
    )
    storage = S3StorageClient(settings=settings)
    auditor = BlockingAuditor()
    pipeline = AuditPipeline(
        auditor=auditor,  # type: ignore[arg-type]
        storage=storage,
        ai_readiness_scanner=_immediate_ai_readiness,
    )
    audit_task = asyncio.create_task(
        execute_run_by_id(
            run_id=run_id,
            session_factory=session_factory,
            pipeline=pipeline,
        )
    )

    await asyncio.wait_for(auditor.started.wait(), timeout=2)
    partial_readiness: dict[str, Any] | None = None
    progress_step: str | None = None
    progress_percent: int = 0
    for _ in range(100):
        async with session_factory() as session:
            run = (
                await session.execute(select(AuditRun).where(AuditRun.id == run_id))
            ).scalar_one()
            partial_readiness = (run.partial_results or {}).get("ai_readiness")
            progress_step = run.progress_step
            progress_percent = run.progress_percent
        if partial_readiness is not None and progress_step == "mobile_scan":
            break
        await asyncio.sleep(0.01)

    assert partial_readiness is not None
    assert partial_readiness["mobile_ttfb_ms"] == 312
    assert partial_readiness["robots_bots"]["OAI-SearchBot"] == "disallowed"
    assert progress_step == "mobile_scan"
    assert progress_percent == 30
    assert not audit_task.done()

    auditor.release.set()
    final_result = await audit_task
    assert final_result["status"] == "healthy"

    async with session_factory() as session:
        final_run = (
            await session.execute(
                select(AuditRun)
                .options(
                    selectinload(AuditRun.script_snapshots),
                    selectinload(AuditRun.incidents),
                )
                .where(AuditRun.id == run_id)
            )
        ).scalar_one()
        assert final_run.progress_step == "complete"
        assert final_run.progress_percent == 100
        assert final_run.ai_readiness_json is not None
        assert final_run.ai_readiness_json["mobile_ttfb_ms"] == 312

        report = await build_audit_report_response(
            final_run,
            storage=storage,
            settings=settings,
        )
        assert report.progress_step == "complete"
        assert report.progress_percent == 100
        assert report.ai_readiness is not None
        assert report.ai_readiness.robots_txt_status == 200
        assert report.ai_readiness.robots_bots["OAI-SearchBot"] == "disallowed"
        assert report.ai_readiness.llms_txt_status == 404
        assert report.ai_readiness.llms_txt_remediation_hint == LLMS_REMEDIATION_HINT
        assert report.ai_readiness.structured_data["Product"] is True
        assert report.ai_readiness.dawn_os2_structured_data is True
        assert report.ai_readiness.mobile_ttfb_ms == 312
        assert report.partial_results.ai_readiness == report.ai_readiness

    await engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_save_recipe_then_progress_hook_does_not_deadlock(
    tmp_path: Path,
) -> None:
    """Regression test: save_recipe() after mobile_scan must not hold an open SQLite
    write lock when progress_hook('desktop_scan', 65) opens a second session."""
    db_file = tmp_path / "sqlite_lock_regression.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_file.as_posix()}",
        connect_args={"timeout": 1},
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    run_id = uuid.uuid4()
    async with session_factory() as session:
        session.add(
            AuditRun(
                id=run_id,
                public_token=f"lock-{uuid.uuid4().hex[:10]}",
                trigger=RunTrigger.PUBLIC_AUDIT.value,
                store_url="https://locktest.example",
                store_domain="locktest.example",
                status="pending",
                progress_step="queued",
                progress_percent=5,
                partial_results={},
            )
        )
        await session.commit()

    class RecipeSavingAuditor:
        async def audit_store(
            self,
            store_url: str,
            *,
            flow_repository: Any = None,
            progress_hook: Any = None,
            **kwargs: Any,
        ) -> StoreAuditResult:
            assert flow_repository is not None
            assert progress_hook is not None
            await progress_hook("mobile_scan", 30)
            await flow_repository.save_recipe(
                "locktest.example",
                CheckoutFlowRecipe(
                    atc_strategy="ajax_cart",
                    checkout_strategy="direct_checkout",
                ),
                store_id=None,
            )
            # This opens a second SQLite session; previously deadlocked with `database is locked`.
            await progress_hook("desktop_scan", 65)
            await progress_hook("analysis", 85)
            return StoreAuditResult(
                store_url=store_url,
                store_domain="locktest.example",
                status=ScanStatus.HEALTHY,
                product_used_url="https://locktest.example/products/item",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
                duration_ms=100,
                viewports=[],
            )

    settings = Settings(
        s3_endpoint_url="",
        s3_access_key_id="",
        s3_secret_access_key="",
        local_artifact_dir=str(tmp_path / "artifacts"),
    )
    storage = S3StorageClient(settings=settings)
    pipeline = AuditPipeline(
        auditor=RecipeSavingAuditor(),  # type: ignore[arg-type]
        storage=storage,
        ai_readiness_scanner=_immediate_ai_readiness,
    )

    final_result = await execute_run_by_id(
        run_id=run_id,
        session_factory=session_factory,
        pipeline=pipeline,
    )
    assert final_result["status"] == "healthy"

    async with session_factory() as session:
        final_run = (
            await session.execute(select(AuditRun).where(AuditRun.id == run_id))
        ).scalar_one()
        assert final_run.status == "healthy"
        assert final_run.progress_step == "complete"
        assert final_run.progress_percent == 100

    await engine.dispose()

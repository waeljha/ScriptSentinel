"""Shared pytest fixtures for ScriptSentinel scanner tests."""

from __future__ import annotations

import os

os.environ.setdefault("TASKIQ_IN_MEMORY", "true")
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

import pytest

from app.scanner.audit_store import BrowserManager


@pytest.fixture(scope="session")
async def shared_browser_manager() -> BrowserManager:
    """Session-scoped Chromium BrowserManager for fast Playwright E2E tests."""
    manager = BrowserManager(headless=True, recycle_after_runs=50)
    await manager.start()
    yield manager
    await manager.close()

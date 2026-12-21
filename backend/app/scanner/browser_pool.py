"""Playwright Chromium browser pool with `asyncio.Semaphore` RAM cap and 50-run recycling.

Designed for 8 GB VPS budgets (Hetzner CX33):
- Strictly Chromium-only (no WebKit/Firefox overhead).
- Enforces `asyncio.Semaphore(max_concurrent_contexts)` so concurrent audits never exhaust RAM.
- Recycles the Chromium OS process every `recycle_after_runs` (default 50) once active contexts drain.
- Guarantees `BrowserContext.close()` and semaphore release inside `finally`.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import sys
import threading
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

import structlog
from playwright.async_api import Browser, BrowserContext, Playwright, async_playwright
from playwright.async_api import Error as PlaywrightError

from app.scanner.models import ViewportProfile

logger = structlog.get_logger(__name__)

_T = TypeVar("_T")

MOBILE_USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1"
)
DESKTOP_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)

CHROMIUM_HARDENED_ARGS: tuple[str, ...] = (
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-background-networking",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-sync",
    "--mute-audio",
    "--no-first-run",
    "--disable-blink-features=AutomationControlled",
)


def _needs_windows_proactor_bridge() -> bool:
    """Return True when running on Windows inside a SelectorEventLoop (e.g. `uvicorn --reload`)."""
    if sys.platform != "win32":
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    return isinstance(loop, asyncio.SelectorEventLoop)


@dataclass(frozen=True, slots=True)
class ViewportSpec:
    """Viewport dimensions and device emulation profile."""

    profile: ViewportProfile
    width: int
    height: int
    is_mobile: bool
    has_touch: bool
    user_agent: str


class BrowserManager:
    """Manages a Playwright Chromium process with semaphore concurrency cap and 50-run recycling."""

    def __init__(
        self,
        *,
        headless: bool = True,
        recycle_after_runs: int = 50,
        max_concurrent_contexts: int = 2,
    ) -> None:
        self._headless = headless
        self._recycle_after_runs = max(1, recycle_after_runs)
        self._max_concurrent_contexts = max(1, max_concurrent_contexts)
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._runs_since_launch: int = 0
        self._total_runs: int = 0
        self._recycle_count: int = 0
        self._active_contexts: int = 0
        self._peak_active_contexts: int = 0
        self._bound_loop: asyncio.AbstractEventLoop | None = None
        self._lock: asyncio.Lock | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._proactor_loop: asyncio.AbstractEventLoop | None = None
        self._proactor_thread: threading.Thread | None = None
        self._thread_lock = threading.Lock()

    def _ensure_loop_primitives(self) -> tuple[asyncio.Lock, asyncio.Semaphore]:
        current_loop = asyncio.get_running_loop()
        if (
            self._lock is None
            or self._semaphore is None
            or self._bound_loop is not current_loop
        ):
            self._bound_loop = current_loop
            self._lock = asyncio.Lock()
            self._semaphore = asyncio.Semaphore(self._max_concurrent_contexts)
        return self._lock, self._semaphore

    def _get_lock(self) -> asyncio.Lock:
        lock, _ = self._ensure_loop_primitives()
        return lock

    def _get_semaphore(self) -> asyncio.Semaphore:
        _, sem = self._ensure_loop_primitives()
        return sem

    def _ensure_proactor_loop(self) -> asyncio.AbstractEventLoop:
        with self._thread_lock:
            if self._proactor_loop is not None and self._proactor_loop.is_running():
                return self._proactor_loop

            ready = threading.Event()
            loop_holder: list[asyncio.AbstractEventLoop] = []

            def _run_loop() -> None:
                policy_cls = getattr(asyncio, "WindowsProactorEventLoopPolicy", None)
                loop = (
                    policy_cls().new_event_loop()
                    if policy_cls is not None
                    else asyncio.new_event_loop()
                )
                asyncio.set_event_loop(loop)
                loop_holder.append(loop)
                loop.call_soon(ready.set)
                try:
                    loop.run_forever()
                finally:
                    loop.close()

            thread = threading.Thread(
                target=_run_loop,
                name="scriptsentinel-playwright-proactor",
                daemon=True,
            )
            thread.start()
            ready.wait(timeout=5.0)
            self._proactor_loop = loop_holder[0]
            self._proactor_thread = thread
            return self._proactor_loop

    async def run_playwright_coro(
        self, coro_factory: Callable[[], Coroutine[Any, Any, _T]]
    ) -> _T:
        """Execute a Playwright coroutine, bridging to ProactorEventLoop on Windows if required."""
        if _needs_windows_proactor_bridge():
            proactor_loop = self._ensure_proactor_loop()
            if asyncio.get_running_loop() is not proactor_loop:
                fut: concurrent.futures.Future[_T] = asyncio.run_coroutine_threadsafe(
                    coro_factory(), proactor_loop
                )
                return await asyncio.wrap_future(fut)
        return await coro_factory()

    @property
    def runs_since_launch(self) -> int:
        return self._runs_since_launch

    @property
    def total_runs(self) -> int:
        return self._total_runs

    @property
    def recycle_count(self) -> int:
        return self._recycle_count

    @property
    def max_concurrent_contexts(self) -> int:
        return self._max_concurrent_contexts

    @property
    def active_contexts(self) -> int:
        return self._active_contexts

    @property
    def peak_active_contexts(self) -> int:
        return self._peak_active_contexts

    async def start(self) -> None:
        await self.run_playwright_coro(self._start_impl)

    async def _start_impl(self) -> None:
        async with self._get_lock():
            await self._ensure_browser_locked()

    async def _ensure_browser_locked(self) -> Browser:
        if self._playwright is None:
            self._playwright = await async_playwright().start()

        needs_recycle = (
            self._browser is not None
            and self._runs_since_launch >= self._recycle_after_runs
            and self._active_contexts == 0
        )
        if needs_recycle:
            logger.info(
                "browser_recycling",
                runs_since_launch=self._runs_since_launch,
                recycle_threshold=self._recycle_after_runs,
            )
            await self._close_browser_locked()
            self._recycle_count += 1

        if self._browser is None or not self._browser.is_connected():
            self._browser = await self._playwright.chromium.launch(
                headless=self._headless,
                args=list(CHROMIUM_HARDENED_ARGS),
            )
            self._runs_since_launch = 0

        return self._browser

    async def _close_browser_locked(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except PlaywrightError as exc:  # pragma: no cover
                logger.warning("browser_close_warning", error=str(exc))
            finally:
                self._browser = None
                self._runs_since_launch = 0

    async def create_ephemeral_context(
        self,
        *,
        viewport: ViewportSpec,
        video_dir: Path | None = None,
        proxy_server: str | None = None,
    ) -> BrowserContext:
        """Create a fresh isolated BrowserContext, recycling Chromium if threshold reached."""
        async with self._get_lock():
            browser = await self._ensure_browser_locked()
            self._runs_since_launch += 1
            self._total_runs += 1

        context_kwargs: dict[str, Any] = {
            "viewport": {"width": viewport.width, "height": viewport.height},
            "is_mobile": viewport.is_mobile,
            "has_touch": viewport.has_touch,
            "user_agent": viewport.user_agent,
            "ignore_https_errors": False,
            "service_workers": "block",
            "locale": "en-US",
            "timezone_id": "Europe/Paris",
        }
        if proxy_server:
            context_kwargs["proxy"] = {"server": proxy_server}
        if video_dir is not None:
            video_dir.mkdir(parents=True, exist_ok=True)
            context_kwargs["record_video_dir"] = str(video_dir)
            context_kwargs["record_video_size"] = {
                "width": viewport.width,
                "height": viewport.height,
            }

        return await browser.new_context(**context_kwargs)

    @asynccontextmanager
    async def managed_context(
        self,
        *,
        viewport: ViewportSpec,
        video_dir: Path | None = None,
        proxy_server: str | None = None,
    ) -> AsyncIterator[BrowserContext]:
        """Acquire semaphore slot, yield an isolated `BrowserContext`, and guarantee cleanup."""
        semaphore = self._get_semaphore()
        await semaphore.acquire()
        context: BrowserContext | None = None
        try:
            context = await self.create_ephemeral_context(
                viewport=viewport,
                video_dir=video_dir,
                proxy_server=proxy_server,
            )
            self._active_contexts += 1
            self._peak_active_contexts = max(self._peak_active_contexts, self._active_contexts)
            yield context
        finally:
            if context is not None:
                self._active_contexts = max(0, self._active_contexts - 1)
                try:
                    await context.close()
                except PlaywrightError as exc:  # pragma: no cover
                    logger.debug("context_close_warning", error=str(exc))
            semaphore.release()

    async def close(self) -> None:
        """Shut down Chromium and Playwright cleanly."""
        proactor_loop = self._proactor_loop
        proactor_thread = self._proactor_thread
        if (
            proactor_loop is not None
            and proactor_loop.is_running()
            and asyncio.get_running_loop() is not proactor_loop
        ):
            fut = asyncio.run_coroutine_threadsafe(self._close_impl(), proactor_loop)
            await asyncio.wrap_future(fut)
            proactor_loop.call_soon_threadsafe(proactor_loop.stop)
            if proactor_thread is not None:
                await asyncio.to_thread(proactor_thread.join, 5.0)
            self._proactor_loop = None
            self._proactor_thread = None
            return

        await self._close_impl()

    async def _close_impl(self) -> None:
        async with self._get_lock():
            await self._close_browser_locked()
            if self._playwright is not None:
                try:
                    await self._playwright.stop()
                finally:
                    self._playwright = None
            self._lock = None
            self._semaphore = None
            self._bound_loop = None

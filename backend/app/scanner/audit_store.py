"""Zero-footprint Playwright Shopify synthetic monitoring engine.

Executes the real shopper journey (`Home -> Product -> Add to Cart -> Click Checkout`,
strictly stopping before payment) across Mobile (390x844) and Desktop (1280x800):
- Detects Checkout Hijacking against the official Shopify domain whitelist
- Audits March 1, 2027 Shopify Script Tag deprecation (`?shop=...myshopify.com`)
- Computes SHA-256 integrity hashes for third-party scripts
- Captures silent JS runtime errors (`pageerror`), broken scripts (404/410), and duplicate jQuery
- Optimizes RAM by closing every BrowserContext and recycling Chromium every 50 runs
- Eliminates false positives via fresh-context consensus re-testing and deletes healthy videos
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import sys
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urljoin, urlparse

import structlog
from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    Request,
    Response,
    Route,
    async_playwright,
)
from playwright.async_api import Error as PlaywrightError

from app.config import Settings, get_settings
from app.scanner.analyzer import (
    build_broken_script_incident,
    build_deprecated_script_tags_incident,
    deduplicate_deprecated_script_tags,
    extract_hostname_from_url,
    is_benign_navigation_abort,
    reconcile_store_audit,
    resolve_hijack_target_host,
)
from app.scanner.checkout_runner import (
    CDPExceptionTracker,
    FlowRepository,
    InMemoryFlowRepository,
    add_to_cart_self_healing,
    attach_cdp_exception_listener,
    discover_product_from_catalog_dom,
    dismiss_modals,
    extract_handle_and_variant_from_url,
    reach_checkout_self_healing,
    resolve_available_variant_on_product_page,
)
from app.scanner.fingerprints import FingerprintMatcher, get_fingerprint_matcher
from app.scanner.models import (
    CapturedScript,
    CheckoutFlowRecipe,
    CheckoutRedirectHop,
    DetectedIncident,
    FunnelStepName,
    FunnelStepResult,
    IncidentSeverity,
    IncidentType,
    JSErrorRecord,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
    normalize_sha256,
)
from app.scanner.product_finder import (
    DiscoveryStatus,
    ProductDiscoveryResult,
    find_available_product,
)
from app.scanner.ssrf_guard import (
    SSRFBlockedError,
    SSRFGuard,
    classify_third_party,
    is_bot_challenge,
    is_checkout_url_whitelisted,
    is_deprecated_script_tag_url,
)

logger = structlog.get_logger(__name__)

ContextHook = Callable[[BrowserContext], Awaitable[None]]
_T = TypeVar("_T")


def _needs_windows_proactor_bridge() -> bool:
    """Return True when running on Windows inside a SelectorEventLoop (e.g. `uvicorn --reload`).

    Playwright spawns its driver via `asyncio.create_subprocess_exec`, which raises
    `NotImplementedError` on Windows `SelectorEventLoop`. Bridging Playwright work onto a
    dedicated `ProactorEventLoop` thread keeps `uvicorn --reload` working seamlessly.
    """
    if sys.platform != "win32":
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    return isinstance(loop, asyncio.SelectorEventLoop)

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

# Regex matching core jQuery library files while excluding unrelated jQuery plugins
JQUERY_CORE_SCRIPT_RE = re.compile(
    r"(?:^|/)(?:jquery(?:[-.](?:\d+(?:\.\d+){1,2}|latest|slim|min))*\.(?:min\.)?js)(?:\?|$)",
    re.IGNORECASE,
)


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
    """Manages a Playwright Chromium process with automatic recycling every N runs."""

    def __init__(
        self,
        *,
        headless: bool = True,
        recycle_after_runs: int = 50,
    ) -> None:
        self._headless = headless
        self._recycle_after_runs = max(1, recycle_after_runs)
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._runs_since_launch: int = 0
        self._total_runs: int = 0
        self._recycle_count: int = 0
        self._lock: asyncio.Lock | None = None
        self._proactor_loop: asyncio.AbstractEventLoop | None = None
        self._proactor_thread: threading.Thread | None = None
        self._thread_lock = threading.Lock()

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def _ensure_proactor_loop(self) -> asyncio.AbstractEventLoop:
        with self._thread_lock:
            if self._proactor_loop is not None and self._proactor_loop.is_running():
                return self._proactor_loop

            ready = threading.Event()
            loop_holder: list[asyncio.AbstractEventLoop] = []

            def _run_loop() -> None:
                # WindowsProactorEventLoopPolicy exists on win32 where this bridge runs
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
        self, coro_factory: Callable[[], Awaitable[_T]]
    ) -> _T:
        """Execute a Playwright coroutine, bridging to ProactorEventLoop if on Windows SelectorEventLoop."""
        if _needs_windows_proactor_bridge():
            proactor_loop = self._ensure_proactor_loop()
            if asyncio.get_running_loop() is not proactor_loop:
                fut = asyncio.run_coroutine_threadsafe(coro_factory(), proactor_loop)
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
            except PlaywrightError as exc:  # pragma: no cover - defensive cleanup
                logger.warning("browser_close_warning", error=str(exc))
            finally:
                self._browser = None
                self._runs_since_launch = 0

    async def create_ephemeral_context(
        self,
        *,
        viewport: ViewportSpec,
        video_dir: Path | None = None,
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
            # Block Service Workers to prevent Playwright CRBrowserContext memory leaks
            "service_workers": "block",
            "locale": "en-US",
            "timezone_id": "Europe/Paris",
        }
        if video_dir is not None:
            video_dir.mkdir(parents=True, exist_ok=True)
            context_kwargs["record_video_dir"] = str(video_dir)
            context_kwargs["record_video_size"] = {
                "width": viewport.width,
                "height": viewport.height,
            }

        return await browser.new_context(**context_kwargs)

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


class StoreAuditor:
    """Runs zero-footprint synthetic audits on Shopify stores."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        browser_manager: BrowserManager | None = None,
        ssrf_guard: SSRFGuard | None = None,
        fingerprint_matcher: FingerprintMatcher | None = None,
        flow_repository: FlowRepository | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._owns_browser = browser_manager is None
        self._browser_manager = browser_manager or BrowserManager(
            headless=self._settings.playwright_headless,
            recycle_after_runs=self._settings.browser_recycle_after_runs,
        )
        self._ssrf_guard = ssrf_guard or SSRFGuard(
            dns_timeout_seconds=self._settings.ssrf_dns_timeout_seconds
        )
        self._fingerprints = fingerprint_matcher or get_fingerprint_matcher()
        self._flow_repository: FlowRepository = flow_repository or InMemoryFlowRepository()

    async def close(self) -> None:
        if self._owns_browser:
            await self._browser_manager.close()

    def _viewport_spec(self, profile: ViewportProfile) -> ViewportSpec:
        if profile == ViewportProfile.MOBILE:
            return ViewportSpec(
                profile=ViewportProfile.MOBILE,
                width=self._settings.mobile_viewport_width,
                height=self._settings.mobile_viewport_height,
                is_mobile=True,
                has_touch=True,
                user_agent=MOBILE_USER_AGENT,
            )
        return ViewportSpec(
            profile=ViewportProfile.DESKTOP,
            width=self._settings.desktop_viewport_width,
            height=self._settings.desktop_viewport_height,
            is_mobile=False,
            has_touch=False,
            user_agent=DESKTOP_USER_AGENT,
        )

    async def audit_store(
        self,
        store_url: str,
        *,
        viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        require_consensus: bool = True,
        keep_video_always: bool = False,
        artifacts_root: Path | None = None,
        product_discovery_override: ProductDiscoveryResult | None = None,
        context_hook: ContextHook | None = None,
        flow_repository: FlowRepository | None = None,
        store_id: uuid.UUID | None = None,
    ) -> StoreAuditResult:
        """Execute a full multi-viewport Shopify audit with anti-false-positive consensus & flow healing."""
        return await self._browser_manager.run_playwright_coro(
            lambda: self._audit_store_impl(
                store_url,
                viewports=viewports,
                require_consensus=require_consensus,
                keep_video_always=keep_video_always,
                artifacts_root=artifacts_root,
                product_discovery_override=product_discovery_override,
                context_hook=context_hook,
                flow_repository=flow_repository,
                store_id=store_id,
            )
        )

    async def _audit_store_impl(
        self,
        store_url: str,
        *,
        viewports: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        require_consensus: bool = True,
        keep_video_always: bool = False,
        artifacts_root: Path | None = None,
        product_discovery_override: ProductDiscoveryResult | None = None,
        context_hook: ContextHook | None = None,
        flow_repository: FlowRepository | None = None,
        store_id: uuid.UUID | None = None,
    ) -> StoreAuditResult:
        started_at = datetime.now(UTC)
        t0 = time.perf_counter()
        active_flow_repo = flow_repository or self._flow_repository

        # 1. Strict anti-SSRF validation BEFORE touching network or Playwright
        validated = await self._ssrf_guard.validate_url(store_url)
        store_domain = validated.hostname
        cached_recipe = await active_flow_repo.get_recipe(store_domain)

        # 2. Discover an in-stock product via /products.json?limit=50 (self-healing)
        discovery = product_discovery_override
        if discovery is None:
            discovery = await find_available_product(
                validated.origin,
                ssrf_guard=self._ssrf_guard,
                limit=50,
                preferred_handle=cached_recipe.product_handle if cached_recipe else None,
                preferred_variant_id=cached_recipe.variant_id if cached_recipe else None,
            )

        if discovery.status == DiscoveryStatus.PASSWORD_PROTECTED:
            return StoreAuditResult(
                store_url=validated.normalized_url,
                store_domain=store_domain,
                status=ScanStatus.PASSWORD_PROTECTED,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )

        if discovery.status == DiscoveryStatus.BOT_CHALLENGE:
            return StoreAuditResult(
                store_url=validated.normalized_url,
                store_domain=store_domain,
                status=ScanStatus.BOT_CHALLENGE,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )

        base_artifacts = (artifacts_root or self._settings.scan_artifacts_dir).resolve()
        run_id = uuid.uuid4().hex[:12]

        # 3. Run synthetic shopper journey across requested viewports
        viewport_results: list[ViewportScanResult] = []
        winning_recipe: CheckoutFlowRecipe | None = None
        product_used_url: str | None = discovery.product_url

        for profile in viewports:
            vp_dir = base_artifacts / f"{run_id}_{profile.value}"
            vp_result, cache_invalidated = await self._audit_single_viewport(
                store_url=validated.normalized_url,
                store_origin=validated.origin,
                store_domain=store_domain,
                discovery=discovery,
                viewport_profile=profile,
                run_dir=vp_dir,
                keep_video_always=keep_video_always,
                context_hook=context_hook,
                cached_recipe=cached_recipe,
            )
            viewport_results.append(vp_result)

            if cache_invalidated and cached_recipe is not None:
                await active_flow_repo.reset_recipe(store_domain)
                cached_recipe = None

            if vp_result.flow_recipe is not None:
                winning_recipe = vp_result.flow_recipe
                cached_recipe = winning_recipe
                await active_flow_repo.save_recipe(
                    store_domain, winning_recipe, store_id=store_id
                )

            if not product_used_url:
                prod_step = next(
                    (s for s in vp_result.steps if s.step == FunnelStepName.PRODUCT and s.url),
                    None,
                )
                if prod_step and prod_step.url:
                    product_used_url = prod_step.url

        # 4. Anti-false-positive consensus re-test in a totally virgin BrowserContext
        consensus_retested = False
        consensus_confirmed = False
        if require_consensus:
            confirmed_results: list[ViewportScanResult] = []
            for vp_result in viewport_results:
                if vp_result.status == ScanStatus.INCIDENT_DETECTED and vp_result.incidents:
                    consensus_retested = True
                    has_funnel_failure = any(
                        inc.incident_type == IncidentType.CHECKOUT_FLOW_FAILURE
                        for inc in vp_result.incidents
                    )
                    if has_funnel_failure and cached_recipe is not None:
                        await active_flow_repo.reset_recipe(store_domain)
                        cached_recipe = None

                    confirm_dir = base_artifacts / f"{run_id}_{vp_result.viewport.value}_confirm"
                    retest, _ = await self._audit_single_viewport(
                        store_url=validated.normalized_url,
                        store_origin=validated.origin,
                        store_domain=store_domain,
                        discovery=discovery,
                        viewport_profile=vp_result.viewport,
                        run_dir=confirm_dir,
                        keep_video_always=keep_video_always,
                        context_hook=context_hook,
                        cached_recipe=None if has_funnel_failure else cached_recipe,
                    )
                    if retest.flow_recipe is not None:
                        winning_recipe = retest.flow_recipe
                        cached_recipe = winning_recipe
                        await active_flow_repo.save_recipe(
                            store_domain, winning_recipe, store_id=store_id
                        )

                    initial_types = {inc.incident_type for inc in vp_result.incidents}
                    retest_types = {inc.incident_type for inc in retest.incidents}
                    overlapping_types = initial_types & retest_types

                    if overlapping_types and retest.status == ScanStatus.INCIDENT_DETECTED:
                        consensus_confirmed = True
                        # Delete initial duplicate video and keep confirmed retest video evidence
                        self._delete_file_safely(vp_result.video_path)
                        retest.incidents = [
                            inc for inc in retest.incidents if inc.incident_type in overlapping_types
                        ]
                        confirmed_results.append(retest)
                    else:
                        # Transient anomaly did NOT reproduce (or retest hit bot_challenge/healthy)
                        self._delete_file_safely(vp_result.video_path)
                        if not keep_video_always:
                            self._delete_file_safely(retest.video_path)
                            retest.video_path = None
                            retest.video_deleted = True
                        if retest.status == ScanStatus.INCIDENT_DETECTED:
                            retest.incidents = []
                            retest.status = ScanStatus.HEALTHY
                        confirmed_results.append(retest)
                else:
                    confirmed_results.append(vp_result)
            viewport_results = confirmed_results

        # 5. Aggregate results across viewports
        return self._aggregate_audit_result(
            store_url=validated.normalized_url,
            store_domain=store_domain,
            product_used_url=product_used_url,
            viewport_results=viewport_results,
            started_at=started_at,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
            consensus_retested=consensus_retested,
            consensus_confirmed=consensus_confirmed,
            flow_recipe=winning_recipe,
        )

    async def _audit_single_viewport(
        self,
        *,
        store_url: str,
        store_origin: str,
        store_domain: str,
        discovery: ProductDiscoveryResult,
        viewport_profile: ViewportProfile,
        run_dir: Path,
        keep_video_always: bool,
        context_hook: ContextHook | None,
        cached_recipe: CheckoutFlowRecipe | None = None,
    ) -> tuple[ViewportScanResult, bool]:
        t0 = time.perf_counter()
        spec = self._viewport_spec(viewport_profile)
        video_dir = run_dir / "video"
        screenshots_dir = run_dir / "screenshots"
        screenshots_dir.mkdir(parents=True, exist_ok=True)

        context: BrowserContext | None = None
        page: Page | None = None
        cdp_tracker: CDPExceptionTracker | None = None
        raw_video_path: Path | None = None

        steps: list[FunnelStepResult] = []
        captured_scripts: dict[str, CapturedScript] = {}
        js_errors: list[JSErrorRecord] = []
        checkout_redirect_chain: list[CheckoutRedirectHop] = []
        checkout_hijack_detected = False
        hijack_target_host: str | None = None
        final_checkout_url: str | None = None
        bot_challenge_detected = False
        password_protected = False
        jquery_versions: list[str] = []
        duplicate_jquery_detected = False
        winning_recipe: CheckoutFlowRecipe | None = None
        cache_invalidated = False

        current_step = FunnelStepName.HOME
        checkout_guard_active = False
        pending_tasks: list[asyncio.Task[Any]] = []
        blocked_hijack_urls: set[str] = set()

        def is_main_frame_navigation(req: Request) -> bool:
            """Return True ONLY for top-level `main_frame` document navigations (never iframes/subresources)."""
            if not req.is_navigation_request():
                return False
            try:
                frame = req.frame
            except PlaywrightError:
                return False
            if frame.parent_frame is not None:
                return False
            if page is not None and frame == page.main_frame:
                return True
            return frame == frame.page.main_frame

        def record_checkout_hop(target_url: str, status_code: int | None = None) -> bool:
            nonlocal checkout_hijack_detected, hijack_target_host
            if not target_url or target_url.startswith(
                ("about:", "javascript:", "data:", "blob:", "chrome-error:", "chrome:")
            ):
                return True
            host = extract_hostname_from_url(target_url) or ""
            whitelisted, reason = is_checkout_url_whitelisted(target_url, store_domain)
            hop = CheckoutRedirectHop(
                url=target_url,
                hostname=host,
                whitelisted=whitelisted,
                reason=reason,
                status_code=status_code,
            )
            if not any(existing.url == hop.url and existing.status_code == hop.status_code for existing in checkout_redirect_chain):
                checkout_redirect_chain.append(hop)
            if not whitelisted:
                checkout_hijack_detected = True
                if hijack_target_host is None and host:
                    hijack_target_host = host
                blocked_hijack_urls.add(target_url)
            return whitelisted

        async def inspect_script_response(response: Response) -> None:
            try:
                req = response.request
                url = response.url
                if not url.startswith("http"):
                    return
                content_type = (response.headers.get("content-type") or "").lower()
                is_js_resource = (
                    req.resource_type == "script"
                    or "javascript" in content_type
                    or "ecmascript" in content_type
                    or urlparse(url).path.lower().endswith(".js")
                )
                if not is_js_resource:
                    return

                status = response.status
                host = (urlparse(url).hostname or "").lower().rstrip(".")
                third_party = classify_third_party(url, store_domain)
                is_script_tag_2027, shop_param = is_deprecated_script_tag_url(url, store_domain)
                is_broken = third_party and (status in (404, 410) or status >= 500)
                failure_reason = f"HTTP {status}" if is_broken else None

                sha256_hex: str | None = None
                size_bytes = 0
                if 200 <= status < 300:
                    try:
                        body = await response.body()
                        size_bytes = len(body)
                        if size_bytes > 0:
                            sha256_hex = normalize_sha256(
                                hashlib.sha256(body).hexdigest(),
                                size_bytes=size_bytes,
                            )
                    except PlaywrightError:
                        # Body may be unavailable if request was redirected or evicted
                        pass

                fp = self._fingerprints.match(url) if third_party else None
                captured_scripts[url] = CapturedScript(
                    url=url,
                    hostname=host,
                    status_code=status,
                    sha256=sha256_hex,
                    size_bytes=size_bytes,
                    content_type=content_type or None,
                    is_third_party=third_party,
                    is_script_tag_2027=is_script_tag_2027,
                    shop_param=shop_param,
                    is_broken=is_broken,
                    failure_reason=failure_reason,
                    app_name=fp.app_name if fp else None,
                    app_category=fp.category if fp else None,
                    migration_hint=fp.migration_guidance if fp else None,
                    viewport=viewport_profile,
                )
            except (PlaywrightError, ValueError, RuntimeError) as exc:  # pragma: no cover - defensive telemetry
                logger.debug("script_response_inspect_error", error=str(exc))

        try:
            context = await self._browser_manager.create_ephemeral_context(
                viewport=spec,
                video_dir=video_dir,
            )

            # Allow optional test/custom routes to be registered before our security route
            # (Playwright evaluates route handlers in LIFO order, so our guard runs FIRST).
            if context_hook is not None:
                await context_hook(context)

            async def security_and_checkout_route(route: Route) -> None:
                req = route.request
                req_url = req.url

                # Allow browser internal URLs
                if req_url.startswith(("about:", "data:", "blob:")):
                    await route.fallback()
                    return

                # 1. Intercept Checkout Hijacking ONLY on main-frame document navigations
                if checkout_guard_active and is_main_frame_navigation(req):
                    is_allowed = record_checkout_hop(req_url)
                    if not is_allowed:
                        logger.warning(
                            "checkout_hijack_blocked",
                            store_domain=store_domain,
                            blocked_url=req_url,
                        )
                        await route.abort("blockedbyclient")
                        return

                # 2. Enforce strict SSRF guard on all network requests
                try:
                    await self._ssrf_guard.validate_url(req_url)
                except SSRFBlockedError as exc:
                    logger.warning(
                        "playwright_ssrf_blocked",
                        url=req_url,
                        reason=exc.reason,
                    )
                    if checkout_guard_active and is_main_frame_navigation(req):
                        record_checkout_hop(req_url)
                    await route.abort("blockedbyclient")
                    return

                await route.fallback()

            await context.route("**/*", security_and_checkout_route)

            # Catch malicious window.open() popups triggered on Checkout click
            def on_new_page(popup: Page) -> None:
                if checkout_guard_active:
                    popup_url = popup.url
                    if popup_url and popup_url != "about:blank":
                        record_checkout_hop(popup_url)
                    popup.on(
                        "framenavigated",
                        lambda frame: record_checkout_hop(frame.url)
                        if frame == popup.main_frame and checkout_guard_active
                        else None,
                    )

            context.on("page", on_new_page)

            page = await context.new_page()
            page.set_default_navigation_timeout(self._settings.scan_navigation_timeout_ms)
            page.set_default_timeout(self._settings.scan_action_timeout_ms)

            cdp_tracker = await attach_cdp_exception_listener(
                context,
                page,
                get_current_step=lambda: current_step,
                viewport=viewport_profile,
                js_errors=js_errors,
            )

            def on_page_error(error: Exception) -> None:
                msg = str(error)
                if any(
                    existing.step == current_step
                    and (msg in existing.message or existing.message in msg)
                    for existing in js_errors
                ):
                    return
                js_errors.append(
                    JSErrorRecord(
                        message=msg,
                        name=type(error).__name__,
                        stack=getattr(error, "stack", None),
                        source="pageerror",
                        step=current_step,
                        viewport=viewport_profile,
                    )
                )

            def on_response(response: Response) -> None:
                # Track HTTP 30x redirects and final hops ONLY on main-frame Checkout navigations
                if checkout_guard_active and is_main_frame_navigation(response.request):
                    if 300 <= response.status < 400 and "location" in response.headers:
                        next_url = urljoin(response.url, response.headers["location"])
                        record_checkout_hop(next_url, status_code=response.status)
                    else:
                        record_checkout_hop(response.url, status_code=response.status)

                task = asyncio.create_task(inspect_script_response(response))
                pending_tasks.append(task)

            def on_request_failed(req: Request) -> None:
                if req.resource_type != "script":
                    return
                if req.url in blocked_hijack_urls or not req.url.startswith("http"):
                    return
                raw_failure: Any = req.failure
                if isinstance(raw_failure, dict):
                    failure_text = str(raw_failure.get("errorText") or "")
                else:
                    failure_text = str(raw_failure or "")
                # Ignore normal browser navigation cancellations when moving across funnel steps
                if is_benign_navigation_abort(failure_text):
                    return
                third_party = classify_third_party(req.url, store_domain)
                if not third_party:
                    return
                if req.url not in captured_scripts:
                    host = (urlparse(req.url).hostname or "").lower().rstrip(".")
                    is_tag_2027, shop_param = is_deprecated_script_tag_url(req.url, store_domain)
                    fp = self._fingerprints.match(req.url)
                    captured_scripts[req.url] = CapturedScript(
                        url=req.url,
                        hostname=host,
                        status_code=None,
                        sha256=None,
                        size_bytes=0,
                        is_third_party=True,
                        is_script_tag_2027=is_tag_2027,
                        shop_param=shop_param,
                        is_broken=True,
                        failure_reason=failure_text or "Network request failed",
                        app_name=fp.app_name if fp else None,
                        app_category=fp.category if fp else None,
                        migration_hint=fp.migration_guidance if fp else None,
                        viewport=viewport_profile,
                    )

            page.on("pageerror", on_page_error)
            page.on("response", on_response)
            page.on("requestfailed", on_request_failed)

            # ------------------------------------------------------------------
            # STEP 1: HOME
            # ------------------------------------------------------------------
            current_step = FunnelStepName.HOME
            step_t0 = time.perf_counter()
            home_resp = await page.goto(store_url, wait_until="domcontentloaded")
            await self._settle_page(page)

            if await self._check_password_page(page):
                password_protected = True
                steps.append(
                    FunnelStepResult(
                        step=FunnelStepName.HOME,
                        success=False,
                        url=page.url,
                        duration_ms=int((time.perf_counter() - step_t0) * 1000),
                        error="Store is password protected (/password).",
                    )
                )
            elif await self._check_bot_challenge(page, home_resp):
                bot_challenge_detected = True
                steps.append(
                    FunnelStepResult(
                        step=FunnelStepName.HOME,
                        success=False,
                        url=page.url,
                        duration_ms=int((time.perf_counter() - step_t0) * 1000),
                        error="Cloudflare / anti-bot challenge detected.",
                    )
                )
            else:
                await dismiss_modals(page)
                home_shot = screenshots_dir / "01_home.png"
                await page.screenshot(path=str(home_shot), full_page=False)
                steps.append(
                    FunnelStepResult(
                        step=FunnelStepName.HOME,
                        success=True,
                        url=page.url,
                        duration_ms=int((time.perf_counter() - step_t0) * 1000),
                        screenshot_path=str(home_shot),
                    )
                )

                # --------------------------------------------------------------
                # STEP 2: PRODUCT (`/products.json?limit=50` or catalog DOM fallback)
                # --------------------------------------------------------------
                current_step = FunnelStepName.PRODUCT
                step_t0 = time.perf_counter()
                target_product_url = discovery.product_url
                target_handle = discovery.product_handle
                target_variant_id = discovery.variant_id

                if target_product_url and (target_handle is None or target_variant_id is None):
                    parsed_handle, parsed_vid = extract_handle_and_variant_from_url(target_product_url)
                    target_handle = target_handle or parsed_handle
                    target_variant_id = target_variant_id or parsed_vid

                if not target_product_url:
                    (
                        target_product_url,
                        target_handle,
                        target_variant_id,
                    ) = await discover_product_from_catalog_dom(
                        page,
                        store_origin,
                        ssrf_guard=self._ssrf_guard,
                        cached_recipe=cached_recipe,
                    )

                if not target_product_url:
                    if cached_recipe is not None:
                        cache_invalidated = True
                    steps.append(
                        FunnelStepResult(
                            step=FunnelStepName.PRODUCT,
                            success=False,
                            url=page.url,
                            duration_ms=int((time.perf_counter() - step_t0) * 1000),
                            error="Unable to locate an available product via /products.json or storefront DOM.",
                        )
                    )
                else:
                    prod_resp = await page.goto(target_product_url, wait_until="domcontentloaded")
                    await self._settle_page(page)
                    if await self._check_password_page(page):
                        password_protected = True
                        steps.append(
                            FunnelStepResult(
                                step=FunnelStepName.PRODUCT,
                                success=False,
                                url=page.url,
                                duration_ms=int((time.perf_counter() - step_t0) * 1000),
                                error="Store is password protected (/password).",
                            )
                        )
                    elif await self._check_bot_challenge(page, prod_resp):
                        bot_challenge_detected = True
                        steps.append(
                            FunnelStepResult(
                                step=FunnelStepName.PRODUCT,
                                success=False,
                                url=page.url,
                                duration_ms=int((time.perf_counter() - step_t0) * 1000),
                                error="Anti-bot challenge (403/429/Turnstile/Akamai/hCaptcha) detected on product page.",
                            )
                        )
                    else:
                        await dismiss_modals(page)
                        resolved_handle, resolved_vid = await resolve_available_variant_on_product_page(
                            page, initial_variant_id=target_variant_id
                        )
                        target_handle = target_handle or resolved_handle
                        target_variant_id = target_variant_id or resolved_vid

                        # Pre-select `?variant={id}` in URL when DOM fallback resolved a variant on a Liquid theme
                        if (
                            target_variant_id is not None
                            and "variant=" not in urlparse(page.url).query
                            and target_handle
                            and await page.locator('form[action*="/cart/add"]').count() > 0
                        ):
                            preselected_url = f"{store_origin}/products/{target_handle}?variant={target_variant_id}"
                            try:
                                validated_pre = await self._ssrf_guard.validate_url(preselected_url)
                                await page.goto(validated_pre.normalized_url, wait_until="domcontentloaded")
                                await self._settle_page(page, extra_wait_ms=200)
                                await dismiss_modals(page)
                            except (SSRFBlockedError, PlaywrightError):
                                pass

                        prod_shot = screenshots_dir / "02_product.png"
                        await page.screenshot(path=str(prod_shot), full_page=False)
                        steps.append(
                            FunnelStepResult(
                                step=FunnelStepName.PRODUCT,
                                success=True,
                                url=page.url,
                                duration_ms=int((time.perf_counter() - step_t0) * 1000),
                                screenshot_path=str(prod_shot),
                            )
                        )

                        # ------------------------------------------------------
                        # STEP 3: SELF-HEALING ADD TO CART (VERIFIED VIA /cart.js)
                        # ------------------------------------------------------
                        current_step = FunnelStepName.ADD_TO_CART
                        step_t0 = time.perf_counter()
                        atc_outcome = await add_to_cart_self_healing(
                            page,
                            variant_id=target_variant_id,
                            cached_recipe=cached_recipe,
                        )
                        if atc_outcome.cache_failed:
                            cache_invalidated = True

                        cart_shot = screenshots_dir / "03_add_to_cart.png"
                        await page.screenshot(path=str(cart_shot), full_page=False)
                        steps.append(
                            FunnelStepResult(
                                step=FunnelStepName.ADD_TO_CART,
                                success=atc_outcome.success,
                                url=page.url,
                                duration_ms=int((time.perf_counter() - step_t0) * 1000),
                                screenshot_path=str(cart_shot),
                                error=None if atc_outcome.success else (
                                    atc_outcome.error or "Could not trigger Add to Cart action."
                                ),
                            )
                        )

                        # ------------------------------------------------------
                        # STEP 4: SELF-HEALING CHECKOUT (STRICT STOP BEFORE PAYMENT)
                        # ------------------------------------------------------
                        if atc_outcome.success:
                            current_step = FunnelStepName.CHECKOUT
                            step_t0 = time.perf_counter()
                            checkout_guard_active = True
                            co_outcome = await reach_checkout_self_healing(
                                page,
                                store_origin=store_origin,
                                store_domain=store_domain,
                                record_hop=record_checkout_hop,
                                is_hijack_detected=lambda: checkout_hijack_detected,
                                cdp_tracker=cdp_tracker,
                                cached_recipe=None if cache_invalidated else cached_recipe,
                                settle_fn=lambda p: self._settle_page(p, extra_wait_ms=500),
                            )
                            if co_outcome.cache_failed:
                                cache_invalidated = True

                            final_checkout_url = co_outcome.final_url or page.url
                            if final_checkout_url and final_checkout_url != "about:blank":
                                record_checkout_hop(final_checkout_url)

                            if co_outcome.bot_challenge:
                                bot_challenge_detected = True

                            # Capture checkout evidence screenshot (never enter payment info!)
                            checkout_shot = screenshots_dir / "04_checkout.png"
                            try:
                                await page.screenshot(path=str(checkout_shot), full_page=False)
                                checkout_shot_str: str | None = str(checkout_shot)
                            except PlaywrightError:
                                checkout_shot_str = None

                            checkout_ok = (
                                co_outcome.success
                                and not checkout_hijack_detected
                                and not bot_challenge_detected
                            )
                            steps.append(
                                FunnelStepResult(
                                    step=FunnelStepName.CHECKOUT,
                                    success=checkout_ok,
                                    url=final_checkout_url,
                                    duration_ms=int((time.perf_counter() - step_t0) * 1000),
                                    screenshot_path=checkout_shot_str,
                                    error=(
                                        "Checkout Hijacking detected: external redirect blocked."
                                        if checkout_hijack_detected
                                        else (
                                            "Anti-bot challenge detected on Checkout."
                                            if bot_challenge_detected
                                            else (
                                                None
                                                if checkout_ok
                                                else (co_outcome.error or "Checkout destination verification failed.")
                                            )
                                        )
                                    ),
                                )
                            )

                            if checkout_ok:
                                winning_recipe = CheckoutFlowRecipe(
                                    product_handle=target_handle,
                                    variant_id=atc_outcome.variant_id or target_variant_id,
                                    atc_strategy=atc_outcome.strategy or "aria_button",
                                    atc_selector=atc_outcome.selector,
                                    checkout_strategy=co_outcome.strategy or "direct_checkout_url",
                                    checkout_selector=co_outcome.selector,
                                )
                            elif cached_recipe is not None:
                                cache_invalidated = True
                        elif cached_recipe is not None:
                            cache_invalidated = True

                # Inspect DOM/JS telemetry for duplicate jQuery before closing page
                if not bot_challenge_detected and not password_protected:
                    jquery_versions, duplicate_jquery_detected = await self._detect_duplicate_jquery(
                        page,
                        list(captured_scripts.values()),
                    )

            # Wait for all async script body SHA-256 inspections to finish
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)

            if page.video is not None:
                raw_video_path = Path(await page.video.path())

        except PlaywrightError as exc:
            logger.warning("playwright_viewport_error", viewport=viewport_profile.value, error=str(exc))
            steps.append(
                FunnelStepResult(
                    step=current_step,
                    success=False,
                    url=page.url if page and not page.is_closed() else store_url,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                    error=f"Playwright execution error: {exc}",
                )
            )
        finally:
            # Always detach CDP, close page, and close context cleanly to release renderer RAM
            if cdp_tracker is not None:
                await cdp_tracker.detach_safely()
            if page is not None and not page.is_closed():
                try:
                    await page.close()
                except PlaywrightError as exc:  # pragma: no cover
                    logger.debug("page_close_warning", error=str(exc))
            if context is not None:
                try:
                    await context.close()
                except PlaywrightError as exc:  # pragma: no cover
                    logger.debug("context_close_warning", error=str(exc))

        # Evaluate deterministic incidents for this viewport
        scripts_list = list(captured_scripts.values())
        incidents = self._build_incidents(
            viewport=viewport_profile,
            store_domain=store_domain,
            checkout_hijack_detected=checkout_hijack_detected,
            hijack_target_host=hijack_target_host,
            checkout_redirect_chain=checkout_redirect_chain,
            scripts=scripts_list,
            js_errors=js_errors,
            duplicate_jquery_detected=duplicate_jquery_detected,
            jquery_versions=jquery_versions,
            steps=steps,
            bot_challenge_detected=bot_challenge_detected,
            password_protected=password_protected,
        )

        if password_protected:
            status = ScanStatus.PASSWORD_PROTECTED
        elif bot_challenge_detected:
            status = ScanStatus.BOT_CHALLENGE
        elif incidents:
            status = ScanStatus.INCIDENT_DETECTED
        else:
            status = ScanStatus.HEALTHY

        # Video Cost Optimization: delete WebM immediately on healthy / isolated runs
        final_video_path: str | None = None
        video_deleted = False
        if raw_video_path is not None and raw_video_path.exists():
            should_keep_video = keep_video_always or (status == ScanStatus.INCIDENT_DETECTED)
            if should_keep_video:
                final_video_path = str(raw_video_path)
            else:
                self._delete_file_safely(str(raw_video_path))
                video_deleted = True

        return (
            ViewportScanResult(
                viewport=viewport_profile,
                width=spec.width,
                height=spec.height,
                status=status,
                store_url=store_url,
                final_checkout_url=final_checkout_url,
                checkout_redirect_chain=checkout_redirect_chain,
                checkout_hijack_detected=checkout_hijack_detected,
                hijack_target_host=hijack_target_host,
                steps=steps,
                scripts=scripts_list,
                js_errors=js_errors,
                jquery_versions=jquery_versions,
                duplicate_jquery_detected=duplicate_jquery_detected,
                incidents=incidents,
                video_path=final_video_path,
                video_deleted=video_deleted,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                bot_challenge_detected=bot_challenge_detected,
                password_protected=password_protected,
                flow_recipe=winning_recipe,
            ),
            cache_invalidated,
        )

    async def _settle_page(self, page: Page, *, extra_wait_ms: int = 350) -> None:
        try:
            await page.wait_for_load_state("networkidle", timeout=4_000)
        except PlaywrightError:
            pass
        if extra_wait_ms > 0:
            await page.wait_for_timeout(extra_wait_ms)

    async def _check_password_page(self, page: Page) -> bool:
        parsed_path = urlparse(page.url).path.lower()
        if "/password" in parsed_path:
            return True
        try:
            has_password_form = await page.locator("form[action='/password'], input[name='password']").count()
            title = (await page.title()).lower()
            if has_password_form > 0 and ("opening soon" in title or "password" in title):
                return True
        except PlaywrightError:
            pass
        return False

    async def _check_bot_challenge(self, page: Page, response: Response | None) -> bool:
        status = response.status if response is not None else None
        headers = dict(response.headers) if response is not None else {}
        try:
            html_snippet = (await page.content())[:8192]
        except PlaywrightError:
            html_snippet = ""
        return is_bot_challenge(
            status_code=status,
            headers=headers,
            body_snippet=html_snippet,
            strict_http_block=True,
        )

    async def _detect_duplicate_jquery(
        self,
        page: Page,
        scripts: list[CapturedScript],
    ) -> tuple[list[str], bool]:
        """Detect multiple core jQuery loads across network scripts and window globals."""
        jquery_script_urls = [
            s.url for s in scripts if JQUERY_CORE_SCRIPT_RE.search(urlparse(s.url).path)
        ]

        versions: list[str] = []
        try:
            dom_info: dict[str, Any] = await page.evaluate(
                """() => {
                    const versions = new Set();
                    if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) {
                        versions.add(String(window.jQuery.fn.jquery));
                    }
                    if (window.$ && window.$.fn && window.$.fn.jquery) {
                        versions.add(String(window.$.fn.jquery));
                    }
                    if (window.__jqueryVersions && Array.isArray(window.__jqueryVersions)) {
                        for (const v of window.__jqueryVersions) versions.add(String(v));
                    }
                    const domScripts = Array.from(document.querySelectorAll('script[src]'))
                        .map(s => s.getAttribute('src') || '')
                        .filter(Boolean);
                    return { versions: Array.from(versions), domScripts };
                }"""
            )
            versions.extend(dom_info.get("versions", []))
            for src in dom_info.get("domScripts", []):
                if JQUERY_CORE_SCRIPT_RE.search(urlparse(src).path) and src not in jquery_script_urls:
                    jquery_script_urls.append(src)
        except PlaywrightError:
            pass

        # Extract semantic versions embedded in script filenames (e.g., jquery-3.6.0.min.js)
        for url in jquery_script_urls:
            match = re.search(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", url, re.IGNORECASE)
            if match and match.group(1) not in versions:
                versions.append(match.group(1))

        unique_jquery_loads = len(set(jquery_script_urls))
        is_duplicate = unique_jquery_loads >= 2 or len(set(versions)) >= 2
        return sorted(set(versions)), is_duplicate

    def _build_incidents(
        self,
        *,
        viewport: ViewportProfile,
        store_domain: str,
        checkout_hijack_detected: bool,
        hijack_target_host: str | None,
        checkout_redirect_chain: list[CheckoutRedirectHop],
        scripts: list[CapturedScript],
        js_errors: list[JSErrorRecord],
        duplicate_jquery_detected: bool,
        jquery_versions: list[str],
        steps: list[FunnelStepResult],
        bot_challenge_detected: bool,
        password_protected: bool,
    ) -> list[DetectedIncident]:
        if bot_challenge_detected or password_protected:
            return []

        incidents: list[DetectedIncident] = []

        if checkout_hijack_detected:
            malicious_hops = [h for h in checkout_redirect_chain if not h.whitelisted]
            resolved_host = hijack_target_host or resolve_hijack_target_host(
                checkout_redirect_chain
            )
            primary_url = malicious_hops[0].url if malicious_hops else None
            host_suffix = f" ({resolved_host})" if resolved_host else ""
            incidents.append(
                DetectedIncident(
                    incident_type=IncidentType.CHECKOUT_HIJACKING,
                    severity=IncidentSeverity.CRITICAL,
                    title=f"Checkout Hijacking Detected{host_suffix}",
                    description=(
                        f"Clicking Checkout attempted a main-frame redirect to unauthorized "
                        f"external domain '{resolved_host or primary_url}' outside the official Shopify whitelist."
                    ),
                    viewport=viewport,
                    evidence={
                        "hostname": resolved_host,
                        "hijack_target_host": resolved_host,
                        "redirect_url": primary_url,
                        "blocked_destinations": [h.model_dump() for h in malicious_hops],
                        "redirect_chain": [h.model_dump() for h in checkout_redirect_chain],
                    },
                )
            )

        deprecated_apps = deduplicate_deprecated_script_tags(
            scripts, store_domain=store_domain
        )
        deprecated_inc = build_deprecated_script_tags_incident(
            deprecated_apps, viewport=viewport
        )
        if deprecated_inc is not None:
            incidents.append(deprecated_inc)

        broken_third_party = [
            s for s in scripts if s.is_broken and s.is_third_party and bool(s.url)
        ]
        broken_inc = build_broken_script_incident(
            broken_third_party, viewport=viewport
        )
        if broken_inc is not None:
            incidents.append(broken_inc)

        if js_errors:
            incidents.append(
                DetectedIncident(
                    incident_type=IncidentType.SILENT_JS_ERROR,
                    severity=IncidentSeverity.HIGH,
                    title=f"{len(js_errors)} Uncaught JavaScript Runtime Error(s)",
                    description="Uncaught runtime JavaScript exceptions occurred during the storefront shopper journey.",
                    viewport=viewport,
                    evidence={
                        "errors": [
                            {"message": e.message, "step": e.step.value, "source": e.source}
                            for e in js_errors
                        ]
                    },
                )
            )

        if duplicate_jquery_detected:
            incidents.append(
                DetectedIncident(
                    incident_type=IncidentType.DUPLICATE_JQUERY,
                    severity=IncidentSeverity.MEDIUM,
                    title="Duplicate jQuery Library Loads Detected",
                    description=(
                        "Multiple core jQuery library files or conflicting versions were loaded on the storefront, "
                        "risking cart/checkout JavaScript regressions and degraded performance."
                    ),
                    viewport=viewport,
                    evidence={"jquery_versions": jquery_versions},
                )
            )

        # Report checkout flow failure if funnel broke without hijacking
        failed_steps = [s for s in steps if not s.success]
        if failed_steps and not checkout_hijack_detected:
            incidents.append(
                DetectedIncident(
                    incident_type=IncidentType.CHECKOUT_FLOW_FAILURE,
                    severity=IncidentSeverity.CRITICAL,
                    title=f"Storefront Funnel Blocked at Step '{failed_steps[0].step.value}'",
                    description=failed_steps[0].error or "Shopper journey could not reach Checkout.",
                    viewport=viewport,
                    evidence={"failed_steps": [s.model_dump() for s in failed_steps]},
                )
            )

        return incidents

    def _aggregate_audit_result(
        self,
        *,
        store_url: str,
        store_domain: str,
        product_used_url: str | None,
        viewport_results: list[ViewportScanResult],
        started_at: datetime,
        elapsed_ms: int,
        consensus_retested: bool,
        consensus_confirmed: bool,
        flow_recipe: CheckoutFlowRecipe | None = None,
    ) -> StoreAuditResult:
        all_errors = [err for vp in viewport_results for err in vp.js_errors]
        all_incidents = [inc for vp in viewport_results for inc in vp.incidents]
        dup_jquery = any(vp.duplicate_jquery_detected for vp in viewport_results)
        hijack = any(vp.checkout_hijack_detected for vp in viewport_results)

        if any(vp.status == ScanStatus.PASSWORD_PROTECTED for vp in viewport_results):
            overall_status = ScanStatus.PASSWORD_PROTECTED
        elif any(vp.status == ScanStatus.BOT_CHALLENGE for vp in viewport_results) and not all_incidents:
            overall_status = ScanStatus.BOT_CHALLENGE
        elif all_incidents:
            overall_status = ScanStatus.INCIDENT_DETECTED
        else:
            overall_status = ScanStatus.HEALTHY

        raw_result = StoreAuditResult(
            store_url=store_url,
            store_domain=store_domain,
            status=overall_status,
            started_at=started_at,
            finished_at=datetime.now(UTC),
            duration_ms=elapsed_ms,
            product_used_url=product_used_url,
            viewport_results=viewport_results,
            js_errors=all_errors,
            duplicate_jquery_detected=dup_jquery,
            checkout_hijack_detected=hijack,
            incidents=all_incidents,
            consensus_retested=consensus_retested,
            consensus_confirmed=consensus_confirmed,
            flow_recipe=flow_recipe,
        )
        return reconcile_store_audit(raw_result)

    @staticmethod
    def _delete_file_safely(path_str: str | None) -> None:
        if not path_str:
            return
        try:
            Path(path_str).unlink(missing_ok=True)
        except OSError:
            pass

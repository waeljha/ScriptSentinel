"""Zero-footprint Playwright Shopify synthetic monitoring orchestrator.

Delegates modular responsibilities to:
- `browser_pool.py`: `BrowserManager` (`asyncio.Semaphore` RAM cap + 50-run Chromium recycling)
- `modal_dismiss.py`: resilient CMP/newsletter popup dismissal (`Escape` + ARIA heuristics)
- `cdp_collector.py`: CDP runtime exceptions, JS SHA-256 hashing, `?shop=` Script Tags & jQuery
- `consensus.py`: virgin-context consensus re-test & strict non-outage isolation
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import structlog
from playwright.async_api import BrowserContext, Frame, Page, Request, Response, Route
from playwright.async_api import Error as PlaywrightError

from app.config import Settings, get_settings
from app.scanner.analyzer import (
    build_broken_script_incident,
    build_deprecated_script_tags_incident,
    deduplicate_deprecated_script_tags,
    extract_hostname_from_url,
    resolve_hijack_target_host,
)
from app.scanner.browser_pool import (
    CHROMIUM_HARDENED_ARGS,
    DESKTOP_USER_AGENT,
    MOBILE_USER_AGENT,
    BrowserManager,
    ViewportSpec,
)
from app.scanner.cdp_collector import (
    JQUERY_CORE_SCRIPT_RE,
    ViewportTelemetryCollector,
    detect_duplicate_jquery,
)
from app.scanner.checkout_runner import (
    FlowRepository,
    InMemoryFlowRepository,
    add_to_cart_self_healing,
    discover_product_from_catalog_dom,
    extract_handle_and_variant_from_url,
    reach_checkout_self_healing,
    resolve_available_variant_on_product_page,
)
from app.scanner.consensus import (
    aggregate_store_audit_result,
    classify_viewport_status,
    delete_file_safely,
    run_consensus_retest,
)
from app.scanner.fingerprints import FingerprintMatcher, get_fingerprint_matcher
from app.scanner.modal_dismiss import dismiss_modals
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
    ObservedCspHeaders,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
)
from app.scanner.product_finder import (
    DiscoveryStatus,
    ProductDiscoveryResult,
    find_available_product,
)
from app.scanner.ssrf_guard import (
    SAFE_BROWSER_PSEUDO_PREFIXES,
    SSRFBlockedError,
    SSRFGuard,
    is_bot_challenge,
    is_checkout_url_whitelisted,
)
from app.scanner.ssrf_proxy import SSRFEgressProxy
from app.services.csp_patch_suggester import extract_csp_headers_from_mapping

logger = structlog.get_logger(__name__)

ContextHook = Callable[[BrowserContext], Awaitable[None]]
ProgressHook = Callable[[str, int], Awaitable[None]]

__all__ = [
    "CHROMIUM_HARDENED_ARGS",
    "DESKTOP_USER_AGENT",
    "JQUERY_CORE_SCRIPT_RE",
    "MOBILE_USER_AGENT",
    "BrowserManager",
    "ContextHook",
    "ProgressHook",
    "StoreAuditor",
    "ViewportSpec",
]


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
            max_concurrent_contexts=self._settings.max_concurrent_browser_contexts,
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
        progress_hook: ProgressHook | None = None,
    ) -> StoreAuditResult:
        """Execute a multi-viewport Shopify audit with consensus & self-healing flow recovery."""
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
                progress_hook=progress_hook,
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
        progress_hook: ProgressHook | None = None,
    ) -> StoreAuditResult:
        started_at = datetime.now(UTC)
        t0 = time.perf_counter()
        active_flow_repo = flow_repository or self._flow_repository

        validated = await self._ssrf_guard.validate_url(store_url)
        store_domain = validated.hostname
        cached_recipe = await active_flow_repo.get_recipe(store_domain)

        discovery = product_discovery_override
        if progress_hook is not None:
            await progress_hook("product_discovery", 15)
        if discovery is None:
            discovery = await find_available_product(
                validated.origin,
                ssrf_guard=self._ssrf_guard,
                limit=50,
                preferred_handle=cached_recipe.product_handle if cached_recipe else None,
                preferred_variant_id=cached_recipe.variant_id if cached_recipe else None,
            )

        if discovery.status in {DiscoveryStatus.PASSWORD_PROTECTED, DiscoveryStatus.BOT_CHALLENGE}:
            iso_status = (
                ScanStatus.PASSWORD_PROTECTED
                if discovery.status == DiscoveryStatus.PASSWORD_PROTECTED
                else ScanStatus.BOT_CHALLENGE
            )
            return StoreAuditResult(
                store_url=validated.normalized_url,
                store_domain=store_domain,
                status=iso_status,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )

        base_artifacts = (artifacts_root or self._settings.scan_artifacts_dir).resolve()
        run_id = uuid.uuid4().hex[:12]

        viewport_results: list[ViewportScanResult] = []
        winning_recipe: CheckoutFlowRecipe | None = None
        product_used_url: str | None = discovery.product_url

        for profile in viewports:
            if progress_hook is not None:
                await progress_hook(
                    "mobile_scan" if profile == ViewportProfile.MOBILE else "desktop_scan",
                    30 if profile == ViewportProfile.MOBILE else 65,
                )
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

        consensus_retested = False
        consensus_confirmed = False
        if require_consensus:
            (
                viewport_results,
                consensus_retested,
                consensus_confirmed,
                winning_recipe,
            ) = await run_consensus_retest(
                viewport_results,
                base_artifacts=base_artifacts,
                run_id=run_id,
                keep_video_always=keep_video_always,
                cached_recipe=cached_recipe,
                winning_recipe=winning_recipe,
                store_domain=store_domain,
                store_id=store_id,
                reset_recipe_fn=active_flow_repo.reset_recipe,
                save_recipe_fn=lambda dom, rec, sid: active_flow_repo.save_recipe(
                    dom, rec, store_id=sid
                ),
                retest_viewport_fn=lambda vp, cdir, crec: self._audit_single_viewport(
                    store_url=validated.normalized_url,
                    store_origin=validated.origin,
                    store_domain=store_domain,
                    discovery=discovery,
                    viewport_profile=vp,
                    run_dir=cdir,
                    keep_video_always=keep_video_always,
                    context_hook=context_hook,
                    cached_recipe=crec,
                ),
            )

        if progress_hook is not None:
            await progress_hook("analysis", 85)

        return aggregate_store_audit_result(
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

        page: Page | None = None
        raw_video_path: Path | None = None

        steps: list[FunnelStepResult] = []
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
        observed_csp_headers: ObservedCspHeaders | None = None

        current_step = FunnelStepName.HOME
        checkout_guard_active = False
        blocked_hijack_urls: set[str] = set()

        def is_main_frame_navigation(req: Request) -> bool:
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
            return bool(frame == frame.page.main_frame)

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
            if not any(
                existing.url == hop.url and existing.status_code == hop.status_code
                for existing in checkout_redirect_chain
            ):
                checkout_redirect_chain.append(hop)
            if not whitelisted:
                checkout_hijack_detected = True
                if hijack_target_host is None and host:
                    hijack_target_host = host
                blocked_hijack_urls.add(target_url)
            return whitelisted

        use_egress_proxy = self._settings.ssrf_egress_proxy_enabled and context_hook is None
        collector = ViewportTelemetryCollector(
            store_domain=store_domain,
            viewport=viewport_profile,
            fingerprints=self._fingerprints,
            get_current_step=lambda: current_step,
            is_checkout_guard_active=lambda: checkout_guard_active,
            is_main_frame_navigation=is_main_frame_navigation,
            record_checkout_hop=record_checkout_hop,
            blocked_hijack_urls=blocked_hijack_urls,
            proxy_enforces_peer_ip=use_egress_proxy,
        )

        from contextlib import AsyncExitStack

        async with AsyncExitStack() as stack:
            proxy_url: str | None = None
            if use_egress_proxy:
                egress_proxy = SSRFEgressProxy(self._ssrf_guard)
                proxy_url = await stack.enter_async_context(egress_proxy.running())
            context = await stack.enter_async_context(
                self._browser_manager.managed_context(
                    viewport=spec,
                    video_dir=video_dir,
                    proxy_server=proxy_url,
                )
            )
            try:
                if context_hook is not None:
                    await context_hook(context)

                async def security_and_checkout_route(route: Route) -> None:
                    req = route.request
                    req_url = req.url

                    if req_url.startswith((*SAFE_BROWSER_PSEUDO_PREFIXES, "about:")):
                        await route.fallback()
                        return

                    if (
                        checkout_guard_active
                        and is_main_frame_navigation(req)
                        and not record_checkout_hop(req_url)
                    ):
                        logger.warning(
                            "checkout_hijack_blocked",
                            store_domain=store_domain,
                            blocked_url=req_url,
                        )
                        await route.abort("blockedbyclient")
                        return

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

                def on_new_page(popup: Page) -> None:
                    if checkout_guard_active:
                        popup_url = popup.url
                        if popup_url and popup_url != "about:blank":
                            record_checkout_hop(popup_url)

                        def _on_popup_frame_nav(frame: Frame) -> None:
                            if frame == popup.main_frame and checkout_guard_active:
                                record_checkout_hop(frame.url)

                        popup.on("framenavigated", _on_popup_frame_nav)

                context.on("page", on_new_page)

                page = await context.new_page()
                page.set_default_navigation_timeout(self._settings.scan_navigation_timeout_ms)
                page.set_default_timeout(self._settings.scan_action_timeout_ms)

                cdp_tracker = await collector.attach(context, page)

                # STEP 1: HOME
                current_step = FunnelStepName.HOME
                step_t0 = time.perf_counter()
                home_resp = await page.goto(store_url, wait_until="domcontentloaded")
                if home_resp is not None:
                    try:
                        resp_headers = await home_resp.all_headers()
                    except PlaywrightError:
                        resp_headers = home_resp.headers
                    observed_csp_headers = extract_csp_headers_from_mapping(
                        resp_headers, source_url=home_resp.url
                    )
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

                    # STEP 2: PRODUCT
                    current_step = FunnelStepName.PRODUCT
                    step_t0 = time.perf_counter()
                    target_product_url = discovery.product_url
                    target_handle = discovery.product_handle
                    target_variant_id = discovery.variant_id

                    if target_product_url and (target_handle is None or target_variant_id is None):
                        parsed_handle, parsed_vid = extract_handle_and_variant_from_url(
                            target_product_url
                        )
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
                        prod_resp = await page.goto(
                            target_product_url, wait_until="domcontentloaded"
                        )
                        if prod_resp is not None and observed_csp_headers is None:
                            try:
                                prod_headers = await prod_resp.all_headers()
                            except PlaywrightError:
                                prod_headers = prod_resp.headers
                            observed_csp_headers = extract_csp_headers_from_mapping(
                                prod_headers, source_url=prod_resp.url
                            )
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
                            resolved_handle, resolved_vid = (
                                await resolve_available_variant_on_product_page(
                                    page, initial_variant_id=target_variant_id
                                )
                            )
                            target_handle = target_handle or resolved_handle
                            target_variant_id = target_variant_id or resolved_vid

                            if (
                                target_variant_id is not None
                                and "variant=" not in urlparse(page.url).query
                                and "variant=" not in urlparse(target_product_url).query
                                and target_handle
                                and await page.locator('form[action*="/cart/add"]').count() > 0
                            ):
                                preselected_url = (
                                    f"{store_origin}/products/{target_handle}?variant={target_variant_id}"
                                )
                                try:
                                    validated_pre = await self._ssrf_guard.validate_url(
                                        preselected_url
                                    )
                                    await page.goto(
                                        validated_pre.normalized_url,
                                        wait_until="domcontentloaded",
                                    )
                                    await self._settle_page(page, extra_wait_ms=150)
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

                            # STEP 3: ADD TO CART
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
                                    error=None
                                    if atc_outcome.success
                                    else (
                                        atc_outcome.error or "Could not trigger Add to Cart action."
                                    ),
                                )
                            )

                            # STEP 4: CHECKOUT (STRICT STOP BEFORE PAYMENT)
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
                                    cached_recipe=cached_recipe,
                                    settle_fn=lambda p: self._settle_page(p, extra_wait_ms=200),
                                )
                                if co_outcome.cache_failed:
                                    cache_invalidated = True

                                final_checkout_url = co_outcome.final_url or page.url
                                if final_checkout_url and final_checkout_url != "about:blank":
                                    record_checkout_hop(final_checkout_url)

                                if co_outcome.bot_challenge:
                                    bot_challenge_detected = True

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
                                                    else (
                                                        co_outcome.error
                                                        or "Checkout destination verification failed."
                                                    )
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
                                        checkout_strategy=co_outcome.strategy
                                        or "direct_checkout_url",
                                        checkout_selector=co_outcome.selector,
                                    )
                                elif cached_recipe is not None:
                                    cache_invalidated = True
                            elif cached_recipe is not None:
                                cache_invalidated = True

                    if not bot_challenge_detected and not password_protected:
                        jquery_versions, duplicate_jquery_detected = await detect_duplicate_jquery(
                            page,
                            list(collector.captured_scripts.values()),
                        )

                await collector.flush_pending()

                if page.video is not None:
                    raw_video_path = Path(await page.video.path())

            except PlaywrightError as exc:
                logger.warning(
                    "playwright_viewport_error",
                    viewport=viewport_profile.value,
                    error=str(exc),
                )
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
                await collector.detach()
                if page is not None and not page.is_closed():
                    try:
                        await page.close()
                    except PlaywrightError as exc:  # pragma: no cover
                        logger.debug("page_close_warning", error=str(exc))

        if collector.ssrf_violations:
            bad_url, bad_reason = collector.ssrf_violations[0]
            raise SSRFBlockedError(
                f"Playwright connected to blocked peer IP (DNS rebinding protection): {bad_reason}",
                url=bad_url,
                reason="blocked_ip",
            )

        scripts_list = list(collector.captured_scripts.values())
        incidents = self._build_incidents(
            viewport=viewport_profile,
            store_domain=store_domain,
            checkout_hijack_detected=checkout_hijack_detected,
            hijack_target_host=hijack_target_host,
            checkout_redirect_chain=checkout_redirect_chain,
            scripts=scripts_list,
            js_errors=collector.js_errors,
            duplicate_jquery_detected=duplicate_jquery_detected,
            jquery_versions=jquery_versions,
            steps=steps,
            bot_challenge_detected=bot_challenge_detected,
            password_protected=password_protected,
        )

        status = classify_viewport_status(
            password_protected=password_protected,
            bot_challenge_detected=bot_challenge_detected,
            incidents=incidents,
        )

        final_video_path: str | None = None
        video_deleted = False
        if raw_video_path is not None and raw_video_path.exists():
            should_keep_video = keep_video_always or (status == ScanStatus.INCIDENT_DETECTED)
            if should_keep_video:
                final_video_path = str(raw_video_path)
            else:
                delete_file_safely(str(raw_video_path))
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
                js_errors=collector.js_errors,
                jquery_versions=jquery_versions,
                duplicate_jquery_detected=duplicate_jquery_detected,
                incidents=incidents,
                video_path=final_video_path,
                video_deleted=video_deleted,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                bot_challenge_detected=bot_challenge_detected,
                password_protected=password_protected,
                flow_recipe=winning_recipe,
                observed_csp_headers=observed_csp_headers,
            ),
            cache_invalidated,
        )

    async def _settle_page(self, page: Page, *, extra_wait_ms: int = 180) -> None:
        try:
            await page.wait_for_load_state("load", timeout=2_200)
        except PlaywrightError:
            pass
        try:
            await page.wait_for_load_state("networkidle", timeout=750)
        except PlaywrightError:
            pass
        if extra_wait_ms > 0:
            await page.wait_for_timeout(extra_wait_ms)

    async def _check_password_page(self, page: Page) -> bool:
        parsed_path = urlparse(page.url).path.lower()
        if "/password" in parsed_path:
            return True
        try:
            has_password_form = await page.locator(
                "form[action='/password'], input[name='password']"
            ).count()
            title = (await page.title()).lower()
            if has_password_form > 0 and ("opening soon" in title or "password" in title):
                return True
        except PlaywrightError:
            pass
        return False

    async def _check_bot_challenge(self, page: Page, response: Response | None) -> bool:
        status_code = response.status if response is not None else None
        headers = dict(response.headers) if response is not None else {}
        try:
            html_snippet = (await page.content())[:8192]
        except PlaywrightError:
            html_snippet = ""
        return is_bot_challenge(
            status_code=status_code,
            headers=headers,
            body_snippet=html_snippet,
            strict_http_block=True,
        )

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

        deprecated_apps = deduplicate_deprecated_script_tags(scripts, store_domain=store_domain)
        deprecated_inc = build_deprecated_script_tags_incident(deprecated_apps, viewport=viewport)
        if deprecated_inc is not None:
            incidents.append(deprecated_inc)

        broken_third_party = [
            s for s in scripts if s.is_broken and s.is_third_party and bool(s.url)
        ]
        broken_inc = build_broken_script_incident(broken_third_party, viewport=viewport)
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

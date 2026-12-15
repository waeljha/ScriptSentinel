"""End-to-end Playwright tests for the ScriptSentinel zero-footprint scanner engine.

Validates:
- Full Shopify funnel (`Home -> Product -> Add to Cart -> Checkout`) on mobile (390x844) & desktop (1280x800)
- Detection of `?shop=...myshopify.com` legacy Script Tags (March 1, 2027 cutoff) & CDN fingerprinting
- Exact SHA-256 hashing of third-party scripts and detection of script mutations
- Blocking and alerting on Checkout Hijacking redirects to unauthorized `.top` domains
- Capture of silent JS `pageerror` exceptions, broken 404/410 scripts, and duplicate jQuery loads
- Password-protected store handling & Cloudflare bot challenge isolation
- Anti-false-positive consensus re-testing, healthy WebM video cleanup, and browser recycling
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from playwright.async_api import BrowserContext, Route

from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.models import IncidentSeverity, IncidentType, ScanStatus, ViewportProfile
from app.scanner.product_finder import DiscoveryStatus, ProductDiscoveryResult
from app.scanner.ssrf_guard import SSRFGuard

STORE_ORIGIN = "https://demo-boutique.example.com"
PRODUCT_URL = f"{STORE_ORIGIN}/products/sentinel-sneaker?variant=42001"


async def _mock_public_dns(hostname: str, port: int) -> list[str]:
    """Return a public IP for mocked HTTPS domains during offline E2E Playwright tests."""
    return ["23.227.38.65"]


def _make_mock_shopify_hook(
    *,
    klaviyo_body: bytes | None = None,
    include_deprecated_script_tag: bool = False,
    include_broken_scripts: bool = False,
    include_duplicate_jquery: bool = False,
    trigger_js_error: bool = False,
    trigger_js_error_once: list[int] | None = None,
    checkout_target_url: str = "https://checkout.shopify.com/998877/checkouts/token123",
    hijack_via_js: bool = False,
    show_blocking_modal: bool = True,
    password_protected: bool = False,
    bot_challenge: bool = False,
    attacker_hits: list[str] | None = None,
):
    """Build a Playwright context route hook serving a complete realistic Shopify storefront."""
    script_payload = klaviyo_body or b"window.__klaviyoLoaded = true; console.log('klaviyo v1');"

    async def hook(context: BrowserContext) -> None:
        async def handle_mock_store(route: Route) -> None:
            url = route.request.url

            if "evil-checkout.top" in url:
                if attacker_hits is not None:
                    attacker_hits.append(url)
                await route.fulfill(status=200, content_type="text/html", body="<h1>Fake Pay</h1>")
                return

            if password_protected:
                if "/password" not in url:
                    await route.fulfill(
                        status=200,
                        content_type="text/html",
                        body=f"<html><head><script>window.location.replace('{STORE_ORIGIN}/password');</script></head><body>Redirecting...</body></html>",
                    )
                    return
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><head><title>Opening soon</title></head>"
                        "<body><form action='/password'><input name='password' type='password'></form></body></html>"
                    ),
                )
                return

            if bot_challenge:
                await route.fulfill(
                    status=403,
                    headers={"cf-mitigated": "challenge", "cf-ray": "abc123-CDG"},
                    content_type="text/html",
                    body=(
                        "<html><head><title>Just a moment...</title></head>"
                        "<body><div id='cf-browser-verification'>Checking your browser...</div>"
                        "<script src='/cdn-cgi/challenge-platform/h/b'></script></body></html>"
                    ),
                )
                return

            # Third-party legacy Shopify Script Tag (?shop=...myshopify.com)
            if "static.klaviyo.com/onsite/js/klaviyo.js" in url:
                await route.fulfill(
                    status=200,
                    content_type="application/javascript",
                    body=script_payload,
                )
                return

            # Broken 404 & 410 third-party scripts
            if "cdn.judge.me/broken-widget.js" in url:
                await route.fulfill(status=404, content_type="text/plain", body="Not Found")
                return
            if "cdn.loox.io/gone-widget.js" in url:
                await route.fulfill(status=410, content_type="text/plain", body="Gone")
                return

            # Duplicate jQuery core scripts
            if "cdn.example-libs.net/jquery-3.6.0.min.js" in url:
                await route.fulfill(
                    status=200,
                    content_type="application/javascript",
                    body=b"window.jQuery = { fn: { jquery: '3.6.0' } }; window.$ = window.jQuery;",
                )
                return
            if "cdn.legacy-app.net/jquery-1.12.4.min.js" in url:
                await route.fulfill(
                    status=200,
                    content_type="application/javascript",
                    body=b"window.__jqueryVersions = ['3.6.0', '1.12.4'];",
                )
                return

            # Legitimate Shopify Checkout page
            if url.startswith("https://checkout.shopify.com/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="<html><head><title>Checkout - Demo Boutique</title></head><body><h1>Express Checkout</h1></body></html>",
                )
                return

            # Build shared <head> script injections for the storefront
            head_scripts = []
            if include_deprecated_script_tag:
                head_scripts.append(
                    '<script src="https://static.klaviyo.com/onsite/js/klaviyo.js?shop=demo-boutique.myshopify.com"></script>'
                )
            if include_broken_scripts:
                head_scripts.append('<script src="https://cdn.judge.me/broken-widget.js"></script>')
                head_scripts.append('<script src="https://cdn.loox.io/gone-widget.js"></script>')
            if include_duplicate_jquery:
                head_scripts.append('<script src="https://cdn.example-libs.net/jquery-3.6.0.min.js"></script>')
                head_scripts.append('<script src="https://cdn.legacy-app.net/jquery-1.12.4.min.js"></script>')

            should_throw_now = trigger_js_error
            if trigger_js_error_once is not None:
                if trigger_js_error_once[0] > 0:
                    should_throw_now = True
                    trigger_js_error_once[0] -= 1
                else:
                    should_throw_now = False

            if should_throw_now:
                head_scripts.append(
                    '<script>setTimeout(() => { throw new TypeError("Silent storefront JS crash"); }, 20);</script>'
                )

            scripts_html = "\n".join(head_scripts)

            modal_html = ""
            if show_blocking_modal:
                modal_html = """
                <div role="dialog" id="promo-modal" style="position:fixed;inset:0;background:rgba(0,0,0,0.6);z-index:9999;">
                    <div style="background:#fff;padding:24px;margin:80px auto;max-width:300px;">
                        <p>Get 10% OFF!</p>
                        <button aria-label="Close" onclick="document.getElementById('promo-modal').remove()">X</button>
                    </div>
                </div>
                """

            # Route 1: Storefront Homepage
            if url in (STORE_ORIGIN, f"{STORE_ORIGIN}/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><title>Demo Boutique</title>{scripts_html}</head>
                      <body>
                        {modal_html}
                        <h1>Demo Boutique</h1>
                        <a href="/products/sentinel-sneaker?variant=42001">Sentinel Sneaker</a>
                      </body>
                    </html>""",
                )
                return

            # Route 2: Product Page
            if "/products/sentinel-sneaker" in url:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><title>Sentinel Sneaker</title>{scripts_html}</head>
                      <body>
                        <h1>Sentinel Sneaker - €129</h1>
                        <form action="/cart/add" method="post" onsubmit="event.preventDefault(); window.location.href='/cart';">
                          <input type="hidden" name="id" value="42001" />
                          <button type="submit" name="add">Add to cart</button>
                        </form>
                      </body>
                    </html>""",
                )
                return

            # Route 3: Cart Page -> Checkout button
            if "/cart" in url:
                if hijack_via_js:
                    checkout_button_html = f"""
                    <button name="checkout" onclick="window.location.href='{checkout_target_url}'">
                        Proceed to Checkout
                    </button>
                    """
                else:
                    checkout_button_html = f"""
                    <a href="{checkout_target_url}" data-checkout-button="true">Proceed to Checkout</a>
                    """

                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><title>Your Cart</title>{scripts_html}</head>
                      <body>
                        <h1>Shopping Cart (1 item)</h1>
                        {checkout_button_html}
                      </body>
                    </html>""",
                )
                return

            await route.fulfill(status=404, content_type="text/plain", body="Unhandled mock route")

        await context.route("**/*", handle_mock_store)

    return hook


async def test_healthy_store_dual_viewport_deletes_video_and_dismisses_modal(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=PRODUCT_URL)

    result = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.MOBILE, ViewportProfile.DESKTOP),
        keep_video_always=False,
        artifacts_root=tmp_path,
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(show_blocking_modal=True),
    )

    assert result.status == ScanStatus.HEALTHY
    assert not result.checkout_hijack_detected
    assert len(result.incidents) == 0
    assert len(result.viewport_results) == 2

    mobile_res, desktop_res = result.viewport_results
    assert (mobile_res.width, mobile_res.height) == (390, 844)
    assert (desktop_res.width, desktop_res.height) == (1280, 800)

    for vp in result.viewport_results:
        assert all(step.success for step in vp.steps)
        assert vp.final_checkout_url == "https://checkout.shopify.com/998877/checkouts/token123"
        # Videos for healthy runs MUST be deleted immediately to optimize storage costs
        assert vp.video_deleted is True
        assert vp.video_path is None


async def test_detects_script_tag_2027_sha256_mutation_broken_scripts_js_errors_and_dup_jquery(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=PRODUCT_URL)

    payload_v1 = b"window.__klaviyo = { version: '1.0.0', mode: 'clean' };"
    expected_sha256_v1 = hashlib.sha256(payload_v1).hexdigest()

    result_v1 = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        artifacts_root=tmp_path / "run_v1",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(
            klaviyo_body=payload_v1,
            include_deprecated_script_tag=True,
            include_broken_scripts=True,
            include_duplicate_jquery=True,
            trigger_js_error=True,
        ),
    )

    assert result_v1.status == ScanStatus.INCIDENT_DETECTED
    assert len(result_v1.deprecated_script_tags) == 1
    klaviyo_script = result_v1.deprecated_script_tags[0]
    assert klaviyo_script.is_script_tag_2027 is True
    assert klaviyo_script.shop_param == "demo-boutique.myshopify.com"
    assert klaviyo_script.app_name == "Klaviyo"
    assert klaviyo_script.sha256 == expected_sha256_v1
    assert klaviyo_script.size_bytes == len(payload_v1)

    # Broken 404 & 410 third-party scripts captured
    broken_statuses = {s.status_code for s in result_v1.broken_scripts}
    assert {404, 410}.issubset(broken_statuses)

    # Silent JS runtime error captured
    assert any("Silent storefront JS crash" in err.message for err in result_v1.js_errors)

    # Duplicate jQuery detected
    assert result_v1.duplicate_jquery_detected is True
    assert {"3.6.0", "1.12.4"}.issubset(set(result_v1.viewport_results[0].jquery_versions))

    incident_types = {inc.incident_type for inc in result_v1.incidents}
    assert IncidentType.SCRIPT_TAG_2027_DEPRECATED in incident_types
    assert IncidentType.BROKEN_THIRD_PARTY_SCRIPT in incident_types
    assert IncidentType.SILENT_JS_ERROR in incident_types
    assert IncidentType.DUPLICATE_JQUERY in incident_types

    # Video MUST be retained on incident runs
    vp_res = result_v1.viewport_results[0]
    assert vp_res.video_deleted is False
    assert vp_res.video_path is not None
    assert Path(vp_res.video_path).exists()

    # Mutate third-party script body and verify SHA-256 hash changes deterministically
    payload_v2 = b"window.__klaviyo = { version: '1.0.1', injected: 'skimmer' };"
    expected_sha256_v2 = hashlib.sha256(payload_v2).hexdigest()
    result_v2 = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        artifacts_root=tmp_path / "run_v2",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(
            klaviyo_body=payload_v2,
            include_deprecated_script_tag=True,
        ),
    )
    assert result_v2.deprecated_script_tags[0].sha256 == expected_sha256_v2
    assert result_v2.deprecated_script_tags[0].sha256 != expected_sha256_v1


async def test_blocks_and_alerts_checkout_hijacking_to_dot_top_domain(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    attacker_hits: list[str] = []
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=PRODUCT_URL)

    result = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        artifacts_root=tmp_path,
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(
            checkout_target_url="https://evil-checkout.top/fake-shopify-pay",
            hijack_via_js=True,
            attacker_hits=attacker_hits,
        ),
    )

    assert result.status == ScanStatus.INCIDENT_DETECTED
    assert result.checkout_hijack_detected is True
    # The route guard MUST abort navigation before reaching the attacker's `.top` server
    assert attacker_hits == []

    hijack_incidents = [
        inc for inc in result.incidents if inc.incident_type == IncidentType.CHECKOUT_HIJACKING
    ]
    assert len(hijack_incidents) == 1
    assert hijack_incidents[0].severity == IncidentSeverity.CRITICAL
    blocked_dests = hijack_incidents[0].evidence["blocked_destinations"]
    assert any(dest["hostname"] == "evil-checkout.top" for dest in blocked_dests)


async def test_isolates_password_protected_and_cloudflare_bot_challenge(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FALLBACK_DOM)

    pw_res = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        artifacts_root=tmp_path / "pw",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(password_protected=True),
    )
    assert pw_res.status == ScanStatus.PASSWORD_PROTECTED
    assert pw_res.incidents == []
    assert pw_res.viewport_results[0].video_deleted is True

    cf_res = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        artifacts_root=tmp_path / "cf",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(bot_challenge=True),
    )
    assert cf_res.status == ScanStatus.BOT_CHALLENGE
    assert cf_res.incidents == []
    assert cf_res.viewport_results[0].video_deleted is True


async def test_consensus_retest_suppresses_transient_error_and_confirms_persistent_hijack(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=PRODUCT_URL)

    # 1. Transient JS error occurs ONLY on the first run -> consensus re-test clears it
    transient_counter = [1]
    transient_result = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        require_consensus=True,
        artifacts_root=tmp_path / "transient",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(trigger_js_error_once=transient_counter),
    )
    assert transient_result.consensus_retested is True
    assert transient_result.consensus_confirmed is False
    assert transient_result.status == ScanStatus.HEALTHY
    assert transient_result.incidents == []
    assert transient_result.viewport_results[0].video_path is None

    # 2. Persistent .top hijack reproduces on re-test -> confirmed + video preserved
    persistent_result = await auditor.audit_store(
        STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        require_consensus=True,
        artifacts_root=tmp_path / "persistent",
        product_discovery_override=discovery,
        context_hook=_make_mock_shopify_hook(
            checkout_target_url="https://evil-checkout.top/pay",
            hijack_via_js=True,
        ),
    )
    assert persistent_result.consensus_retested is True
    assert persistent_result.consensus_confirmed is True
    assert persistent_result.status == ScanStatus.INCIDENT_DETECTED
    assert persistent_result.checkout_hijack_detected is True
    assert persistent_result.viewport_results[0].video_path is not None
    assert Path(persistent_result.viewport_results[0].video_path).exists()


async def test_browser_manager_recycles_process_at_threshold() -> None:
    manager = BrowserManager(headless=True, recycle_after_runs=2)
    try:
        from app.scanner.audit_store import DESKTOP_USER_AGENT, ViewportSpec

        spec = ViewportSpec(
            profile=ViewportProfile.DESKTOP,
            width=1280,
            height=800,
            is_mobile=False,
            has_touch=False,
            user_agent=DESKTOP_USER_AGENT,
        )
        for _ in range(3):
            ctx = await manager.create_ephemeral_context(viewport=spec)
            await ctx.close()

        assert manager.total_runs == 3
        assert manager.recycle_count == 1
        assert manager.runs_since_launch == 1
    finally:
        await manager.close()


async def test_browser_pool_semaphore_caps_concurrent_contexts() -> None:
    import asyncio

    from app.scanner.browser_pool import DESKTOP_USER_AGENT, BrowserManager, ViewportSpec
    from app.scanner.checkout_runner import is_legitimate_checkout_destination

    # Verify pay.shopify.com is recognized as a legitimate core Shopify checkout destination
    whitelisted, legit, _ = is_legitimate_checkout_destination(
        "https://pay.shopify.com/sessions/sh-pay-123",
        "demo-boutique.example.com",
    )
    assert whitelisted is True
    assert legit is True

    manager = BrowserManager(headless=True, recycle_after_runs=50, max_concurrent_contexts=2)
    try:
        spec = ViewportSpec(
            profile=ViewportProfile.DESKTOP,
            width=1280,
            height=800,
            is_mobile=False,
            has_touch=False,
            user_agent=DESKTOP_USER_AGENT,
        )

        async def _worker() -> None:
            async with manager.managed_context(viewport=spec):
                await asyncio.sleep(0.08)

        await asyncio.gather(_worker(), _worker(), _worker(), _worker())
        assert manager.peak_active_contexts <= 2
        assert manager.active_contexts == 0
        assert manager.total_runs == 4
    finally:
        await manager.close()

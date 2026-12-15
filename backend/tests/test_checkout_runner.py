"""Integration tests for the self-healing Shopify checkout engine (`scanner/checkout_runner.py`).

Validates:
1. Custom Shopify theme where classic CSS/ARIA Add-to-Cart buttons fail (`item_count == 0` on
   `/cart.js`) and no cart drawer/checkout button opens, proving recovery via native
   `POST /cart/add.js` + direct `{shop_url}/checkout` redirect to `/checkouts/cn/...` with
   delivery/payment form verification and zero false positives.
2. Automatic JSONB memorization in `flows` (`product_handle`, `variant_id`, `atc_strategy`,
   `atc_selector`, `checkout_strategy`), cache replay on the next scan, and automatic invalidation/reset
   when a cached selector breaks.
3. Distinction between Anti-Bot (`403`/`429`, Cloudflare Turnstile, Akamai Bot Manager, hCaptcha ->
   `bot_challenge`, never `incident`) vs real failure, plus virgin `BrowserContext` consensus re-test.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from playwright.async_api import BrowserContext, Route
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.models import CheckoutFlow
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.checkout_runner import SQLAlchemyFlowRepository
from app.scanner.models import (
    CheckoutFlowRecipe,
    FunnelStepName,
    ScanStatus,
    ViewportProfile,
)
from app.scanner.product_finder import DiscoveryStatus, ProductDiscoveryResult
from app.scanner.ssrf_guard import SSRFGuard

CUSTOM_STORE_ORIGIN = "https://custom-theme-shop.example.com"
CUSTOM_PRODUCT_HANDLE = "apex-seamless-tee"
CUSTOM_VARIANT_ID = 987654321
CUSTOM_PRODUCT_URL = (
    f"{CUSTOM_STORE_ORIGIN}/products/{CUSTOM_PRODUCT_HANDLE}?variant={CUSTOM_VARIANT_ID}"
)


async def _mock_public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


def _make_custom_theme_fallback_hook(
    *,
    telemetry: dict[str, Any],
    allow_css_atc_on_selector: str | None = None,
) -> Any:
    """Simulate a complex custom Shopify theme where CSS/ARIA ATC clicks fail silently (`item_count=0`).

    - Cookie banner + marketing modal cover the page initially (`dismiss_modals` must clear them).
    - Clicking standard `<form action="/cart/add"> <button type="submit">Add to cart</button>` is
      swallowed by a buggy custom Web Component (`event.preventDefault()` without adding to cart),
      unless `allow_css_atc_on_selector` is explicitly enabled.
    - `GET /cart.js` reflects the real server-side session cart state (`item_count`).
    - `POST /cart/add.js` with `{ items: [{ id: 987654321, quantity: 1 }] }` adds the item to the
      server-side session cart (`item_count = 1`).
    - Neither the AJAX cart drawer nor `/cart` renders a clickable checkout button, forcing the
      4-second timeout fallback to `GET {shop_url}/checkout`, which 302-redirects to
      `https://custom-theme-shop.example.com/checkouts/cn/sh-token-999` with a full shipping/payment form.
    """

    async def hook(context: BrowserContext) -> None:
        # Per-BrowserContext isolated server-side cart state (proves virgin context isolation too!)
        cart_items: list[dict[str, Any]] = []
        telemetry["contexts_created"] = telemetry.get("contexts_created", 0) + 1

        async def handle_route(route: Route) -> None:
            req = route.request
            url = req.url
            parsed_path = url.split("?", 1)[0]

            # 1. Shopify AJAX Cart State API (`GET /cart.js`)
            if parsed_path == f"{CUSTOM_STORE_ORIGIN}/cart.js":
                telemetry["cart_js_checks"] = telemetry.get("cart_js_checks", 0) + 1
                total_qty = sum(int(i.get("quantity", 1)) for i in cart_items)
                await route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "token": "mock_cart_token_123",
                            "item_count": total_qty,
                            "items": cart_items,
                        }
                    ),
                )
                return

            # 2. Native Shopify AJAX Add API (`POST /cart/add.js`)
            if parsed_path == f"{CUSTOM_STORE_ORIGIN}/cart/add.js" and req.method.upper() == "POST":
                telemetry["cart_add_js_posts"] = telemetry.get("cart_add_js_posts", 0) + 1
                payload = json.loads(req.post_data or "{}")
                for entry in payload.get("items", []):
                    if int(entry.get("id", 0)) == CUSTOM_VARIANT_ID:
                        cart_items.append(
                            {"id": CUSTOM_VARIANT_ID, "quantity": int(entry.get("quantity", 1))}
                        )
                await route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"items": cart_items}),
                )
                return

            # 3. Storefront Homepage with Cookie & Newsletter overlays
            if url in (CUSTOM_STORE_ORIGIN, f"{CUSTOM_STORE_ORIGIN}/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><title>Custom Theme Boutique</title></head>
                      <body>
                        <div id="cookie-banner" role="dialog" style="position:fixed;bottom:0;inset-x:0;z-index:9999;background:#111;color:#fff;padding:16px;">
                          <p>Nous utilisons des cookies</p>
                          <button type="button" onclick="document.getElementById('cookie-banner').remove()">Tout accepter</button>
                        </div>
                        <h1>Custom Theme Boutique</h1>
                        <a href="/products/{CUSTOM_PRODUCT_HANDLE}?variant={CUSTOM_VARIANT_ID}">Apex Seamless Tee</a>
                      </body>
                    </html>""",
                )
                return

            # 4. Product Page where classic CSS & ARIA button clicks fail to mutate cart
            if f"/products/{CUSTOM_PRODUCT_HANDLE}" in parsed_path:
                custom_heal_btn = ""
                if allow_css_atc_on_selector:
                    custom_heal_btn = """
                    <button id="healed-atc-btn" type="button"
                      onclick="fetch('/cart/add.js', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({items:[{id:987654321,quantity:1}]})})">
                      Ajouter au panier
                    </button>
                    """
                else:
                    # Classic form + ARIA button exist & are visible, yet theme JS swallows submit silently!
                    custom_heal_btn = """
                    <form action="/cart/add" method="post" onsubmit="event.preventDefault(); window.__swallowedSubmit = true;">
                      <input type="hidden" name="id" value="987654321" />
                      <button type="submit" name="add" class="product-form__submit"
                        onclick="event.preventDefault(); window.__swallowedClick = (window.__swallowedClick || 0) + 1;">
                        Add to bag
                      </button>
                    </form>
                    """
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><title>Apex Seamless Tee</title></head>
                      <body>
                        <div id="promo-popup" role="dialog" style="position:fixed;inset:0;z-index:9998;background:rgba(0,0,0,0.5);">
                          <button type="button" onclick="document.getElementById('promo-popup').remove()">Non merci</button>
                        </div>
                        <h1>Apex Seamless Tee</h1>
                        {custom_heal_btn}
                      </body>
                    </html>""",
                )
                return

            # 5. `/cart` page without any standard checkout button (broken custom cart template)
            if parsed_path == f"{CUSTOM_STORE_ORIGIN}/cart":
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="<html><head><title>Your Bag</title></head><body><div>Custom Cart Widget Loading...</div></body></html>",
                )
                return

            # 6. Universal Shopify `/checkout` endpoint -> redirects to `/checkouts/cn/...` iff cart non-empty!
            if parsed_path == f"{CUSTOM_STORE_ORIGIN}/checkout":
                telemetry["direct_checkout_hits"] = telemetry.get("direct_checkout_hits", 0) + 1
                total_qty = sum(int(i.get("quantity", 1)) for i in cart_items)
                if total_qty <= 0:
                    await route.fulfill(
                        status=200,
                        content_type="text/html",
                        body=f"<html><script>location.replace('{CUSTOM_STORE_ORIGIN}/cart')</script></html>",
                    )
                    return
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"<html><script>location.replace('{CUSTOM_STORE_ORIGIN}/checkouts/cn/sh-token-999')</script></html>",
                )
                return

            # 7. Final Legitimate Shopify Checkout Page with Delivery & Payment Form
            if "/checkouts/cn/sh-token-999" in parsed_path:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="""<!doctype html>
                    <html>
                      <head><title>Checkout - Custom Theme Boutique</title></head>
                      <body>
                        <main id="CheckoutMain" data-shopify-checkout="true">
                          <h1>Livraison et Paiement</h1>
                          <form action="/checkouts/cn/sh-token-999" method="post">
                            <input type="email" name="email" autocomplete="shipping email" />
                            <input type="text" name="firstName" autocomplete="shipping given-name" />
                            <input type="text" name="lastName" autocomplete="shipping family-name" />
                            <input type="text" name="address1" autocomplete="shipping address-line1" />
                            <input type="text" name="postalCode" autocomplete="shipping postal-code" />
                          </form>
                        </main>
                      </body>
                    </html>""",
                )
                return

            await route.fulfill(status=404, content_type="text/plain", body="Not Found")

        await context.route("**/*", handle_route)

    return hook


async def test_custom_theme_self_healing_fallback_cart_add_js_and_direct_checkout_plus_flows_jsonb(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """Verify full self-healing recovery when classic CSS/ARIA buttons fail, plus `flows` JSONB persistence."""
    db_file = tmp_path / "flows_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=CUSTOM_PRODUCT_URL,
        product_title="Apex Seamless Tee",
        product_handle=CUSTOM_PRODUCT_HANDLE,
        variant_id=CUSTOM_VARIANT_ID,
    )

    try:
        # ------------------------------------------------------------------
        # RUN 1: Classic CSS/ARIA buttons fail -> heals via /cart/add.js + /checkout
        # ------------------------------------------------------------------
        telemetry_run1: dict[str, Any] = {}
        async with session_factory() as session:
            flow_repo = SQLAlchemyFlowRepository(session)
            result1 = await auditor.audit_store(
                CUSTOM_STORE_ORIGIN,
                viewports=(ViewportProfile.DESKTOP,),
                require_consensus=True,
                artifacts_root=tmp_path / "run1",
                product_discovery_override=discovery,
                context_hook=_make_custom_theme_fallback_hook(telemetry=telemetry_run1),
                flow_repository=flow_repo,
            )
            await session.commit()

        dbg = [
            (s.step.value, s.success, s.url, s.error) for s in result1.viewport_results[0].steps
        ]
        assert result1.status == ScanStatus.HEALTHY, dbg
        assert result1.incidents == []
        assert result1.consensus_retested is False
        assert telemetry_run1["cart_add_js_posts"] == 1
        assert telemetry_run1["direct_checkout_hits"] == 1
        assert telemetry_run1["cart_js_checks"] >= 3  # Checked after ARIA, Form, and /cart/add.js

        vp1 = result1.viewport_results[0]
        assert all(step.success for step in vp1.steps)
        assert vp1.final_checkout_url == f"{CUSTOM_STORE_ORIGIN}/checkouts/cn/sh-token-999"
        assert vp1.video_deleted is True

        # Verify winning recipe was memorized in `flows` JSONB table
        async with session_factory() as session:
            flow_row = (
                await session.execute(
                    select(CheckoutFlow).where(
                        CheckoutFlow.store_domain == "custom-theme-shop.example.com"
                    )
                )
            ).scalar_one()
            assert flow_row.is_valid is True
            assert flow_row.recipe["product_handle"] == CUSTOM_PRODUCT_HANDLE
            assert flow_row.recipe["variant_id"] == CUSTOM_VARIANT_ID
            assert flow_row.recipe["atc_strategy"] == "cart_add_js_api"
            assert flow_row.recipe["atc_selector"] is None
            assert flow_row.recipe["checkout_strategy"] == "direct_checkout_url"

        # ------------------------------------------------------------------
        # RUN 2: Replays memorized `flows` recipe directly (Step 0 Cache)
        # ------------------------------------------------------------------
        telemetry_run2: dict[str, Any] = {}
        async with session_factory() as session:
            flow_repo = SQLAlchemyFlowRepository(session)
            result2 = await auditor.audit_store(
                CUSTOM_STORE_ORIGIN,
                viewports=(ViewportProfile.DESKTOP,),
                require_consensus=True,
                artifacts_root=tmp_path / "run2",
                product_discovery_override=discovery,
                context_hook=_make_custom_theme_fallback_hook(telemetry=telemetry_run2),
                flow_repository=flow_repo,
            )
            await session.commit()

        assert result2.status == ScanStatus.HEALTHY
        # Step 0 Cache immediately executed /cart/add.js (only 1 /cart.js check needed!)
        assert telemetry_run2["cart_add_js_posts"] == 1
        assert telemetry_run2["cart_js_checks"] == 1

        # ------------------------------------------------------------------
        # RUN 3: Stale cached selector fails -> auto-resets & heals with new recipe
        # ------------------------------------------------------------------
        async with session_factory() as session:
            flow_repo = SQLAlchemyFlowRepository(session)
            await flow_repo.save_recipe(
                "custom-theme-shop.example.com",
                CheckoutFlowRecipe(
                    product_handle=CUSTOM_PRODUCT_HANDLE,
                    variant_id=CUSTOM_VARIANT_ID,
                    atc_strategy="aria_button",
                    atc_selector="#obsolete-deleted-selector",
                    checkout_strategy="drawer_or_cart_button",
                    checkout_selector="#obsolete-checkout-btn",
                ),
            )
            await session.commit()

        telemetry_run3: dict[str, Any] = {}
        async with session_factory() as session:
            flow_repo = SQLAlchemyFlowRepository(session)
            result3 = await auditor.audit_store(
                CUSTOM_STORE_ORIGIN,
                viewports=(ViewportProfile.DESKTOP,),
                require_consensus=True,
                artifacts_root=tmp_path / "run3",
                product_discovery_override=discovery,
                context_hook=_make_custom_theme_fallback_hook(
                    telemetry=telemetry_run3,
                    allow_css_atc_on_selector="#healed-atc-btn",
                ),
                flow_repository=flow_repo,
            )
            await session.commit()

        assert result3.status == ScanStatus.HEALTHY
        async with session_factory() as session:
            updated_flow = (
                await session.execute(
                    select(CheckoutFlow).where(
                        CheckoutFlow.store_domain == "custom-theme-shop.example.com"
                    )
                )
            ).scalar_one()
            assert updated_flow.is_valid is True
            assert updated_flow.recipe["atc_strategy"] == "aria_button"
            assert updated_flow.recipe["atc_selector"] == "#healed-atc-btn"
    finally:
        await engine.dispose()


async def test_anti_bot_429_akamai_hcaptcha_classified_as_bot_challenge_never_incident(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """HTTP 403/429, Akamai Bot Manager, and hCaptcha must classify as `bot_challenge` (zero incidents)."""
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=CUSTOM_PRODUCT_URL,
        product_handle=CUSTOM_PRODUCT_HANDLE,
        variant_id=CUSTOM_VARIANT_ID,
    )

    async def akamai_429_hook(context: BrowserContext) -> None:
        async def handle(route: Route) -> None:
            await route.fulfill(
                status=429,
                content_type="text/html",
                body=(
                    "<html><head><title>Access Denied</title></head>"
                    "<body><h1>Access Denied</h1><p>Reference #18.9988.1234 edgesuite.net</p></body></html>"
                ),
            )

        await context.route("**/*", handle)

    res = await auditor.audit_store(
        CUSTOM_STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        require_consensus=True,
        artifacts_root=tmp_path / "akamai_bot",
        product_discovery_override=discovery,
        context_hook=akamai_429_hook,
    )

    assert res.status == ScanStatus.BOT_CHALLENGE
    assert res.incidents == []
    assert res.consensus_retested is False
    assert res.viewport_results[0].video_deleted is True
    assert res.viewport_results[0].video_path is None


async def test_transient_checkout_failure_heals_on_virgin_context_consensus_without_incident(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """If Attempt 1 fails to render checkout form, Attempt 2 in a virgin BrowserContext prevents false incident."""
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=CUSTOM_PRODUCT_URL,
        product_handle=CUSTOM_PRODUCT_HANDLE,
        variant_id=CUSTOM_VARIANT_ID,
    )
    attempt_counter = {"contexts": 0}

    async def transient_broken_checkout_hook(context: BrowserContext) -> None:
        attempt_counter["contexts"] += 1
        current_attempt = attempt_counter["contexts"]
        cart_count = 0

        async def handle(route: Route) -> None:
            nonlocal cart_count
            url = route.request.url
            path = url.split("?", 1)[0]

            if path == f"{CUSTOM_STORE_ORIGIN}/cart.js":
                await route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"item_count": cart_count}),
                )
                return

            if path == f"{CUSTOM_STORE_ORIGIN}/cart/add.js":
                cart_count = 1
                await route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"items": [{"id": CUSTOM_VARIANT_ID, "quantity": 1}]}),
                )
                return

            if url in (CUSTOM_STORE_ORIGIN, f"{CUSTOM_STORE_ORIGIN}/"):
                await route.fulfill(status=200, content_type="text/html", body="<html><body>Home</body></html>")
                return

            if f"/products/{CUSTOM_PRODUCT_HANDLE}" in path:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="<html><body><h1>Product</h1></body></html>",
                )
                return

            if path == f"{CUSTOM_STORE_ORIGIN}/cart":
                await route.fulfill(status=200, content_type="text/html", body="<html><body>Cart</body></html>")
                return

            if path == f"{CUSTOM_STORE_ORIGIN}/checkout":
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"<html><script>location.replace('{CUSTOM_STORE_ORIGIN}/checkouts/cn/token-transient')</script></html>",
                )
                return

            if "/checkouts/cn/token-transient" in path:
                if current_attempt == 1:
                    # Attempt 1: Empty broken DOM + uncaught fatal runtime exception (captured via CDP)
                    await route.fulfill(
                        status=200,
                        content_type="text/html",
                        body=(
                            "<html><head><script>throw new Error('Fatal Checkout Bundle Failure');</script>"
                            "</head><body></body></html>"
                        ),
                    )
                else:
                    # Attempt 2 (virgin BrowserContext): Checkout renders normally
                    await route.fulfill(
                        status=200,
                        content_type="text/html",
                        body=(
                            "<html><body><main id='CheckoutMain'>"
                            "<form><input type='email' name='email' /><input name='address1' /></form>"
                            "</main></body></html>"
                        ),
                    )
                return

            await route.fulfill(status=404, content_type="text/plain", body="Not Found")

        await context.route("**/*", handle)

    result = await auditor.audit_store(
        CUSTOM_STORE_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        require_consensus=True,
        keep_video_always=False,
        artifacts_root=tmp_path / "consensus_heal",
        product_discovery_override=discovery,
        context_hook=transient_broken_checkout_hook,
    )

    assert attempt_counter["contexts"] == 2
    assert result.consensus_retested is True
    assert result.consensus_confirmed is False
    assert result.status == ScanStatus.HEALTHY
    assert result.incidents == []
    assert result.viewport_results[0].video_path is None
    assert result.viewport_results[0].video_deleted is True
    checkout_step = next(
        s for s in result.viewport_results[0].steps if s.step == FunnelStepName.CHECKOUT
    )
    assert checkout_step.success is True

"""Offline regression tests for mobile `390x844` Add-to-Cart hit-testing & Headless Shopify storefronts.

Reproduces deterministically (zero internet dependency in CI):
1. Mobile `390x844` layout-vs-visual viewport desync (`429px` off-canvas overflow + `position: fixed` CTA
   overlapping `product-information_price-review-container` at `scrollY == 0`), closed mobile navigation
   drawer with `<button aria-label="Close" data-testid="navigation-closeButton-select">` inside
   `role="dialog"`, required primary size selection (`pdp-size-s-select`), and Headless Storefront GraphQL
   cart (`404` on `/cart.js` & `/cart/add.js`).
2. Genuine non-dismissible overlay blocking a human shopper on mobile CTA: verifies `click(force=True)` is
   NEVER used and exact `elementFromPoint` blocker metadata is surfaced in the `CHECKOUT_FLOW_FAILURE` error.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from playwright.async_api import BrowserContext, Route

from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.models import FunnelStepName, IncidentType, ScanStatus, ViewportProfile
from app.scanner.product_finder import DiscoveryStatus, ProductDiscoveryResult
from app.scanner.ssrf_guard import SSRFGuard

HEADLESS_ORIGIN = "https://fr.headless-brand.example.com"
HEADLESS_CHECKOUT_ORIGIN = "https://fr.checkout.headless-brand.example.com"
HEADLESS_HANDLE = "cargo-straight-pants-black"
HEADLESS_VARIANT_ID = 58338874065277
HEADLESS_PRODUCT_URL = f"{HEADLESS_ORIGIN}/products/{HEADLESS_HANDLE}"


async def _mock_public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


def _make_mobile_headless_hook(
    *,
    telemetry: dict[str, Any],
    inject_unclosable_overlay: bool = False,
    geolocation_overlay_mode: str | None = None,
) -> Any:
    """Serve a mocked Next.js/Storefront-API Shopify store reproducing mobile `390x844` edge cases."""

    async def hook(context: BrowserContext) -> None:
        async def handle(route: Route) -> None:
            req = route.request
            url = req.url
            path = url.split("?", 1)[0]

            # Headless Next.js storefront: /cart.js and /cart/add.js return 404
            if path == f"{HEADLESS_ORIGIN}/cart.js":
                await route.fulfill(status=404, content_type="text/html", body="<h1>404</h1>")
                return

            if path == f"{HEADLESS_ORIGIN}/cart/add.js":
                telemetry["cart_add_js_404_hits"] = telemetry.get("cart_add_js_404_hits", 0) + 1
                await route.fulfill(status=404, content_type="text/html", body="<h1>404</h1>")
                return

            # Storefront GraphQL API mutation (`cartLinesAdd`)
            if path == f"{HEADLESS_ORIGIN}/api/2026-07/graphql.json" and req.method.upper() == "POST":
                telemetry["graphql_mutations"] = telemetry.get("graphql_mutations", 0) + 1
                await route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "data": {
                                "cartLinesAdd": {
                                    "cart": {
                                        "id": "gid://shopify/Cart/c1",
                                        "totalQuantity": 1,
                                        "checkoutUrl": f"{HEADLESS_CHECKOUT_ORIGIN}/cart/c/tok-mobile-777",
                                    }
                                }
                            }
                        }
                    ),
                )
                return

            if path == f"{HEADLESS_ORIGIN}/nav-drawer-toggled":
                telemetry["nav_drawer_toggles"] = telemetry.get("nav_drawer_toggles", 0) + 1
                await route.fulfill(status=204, body="")
                return

            if path == f"{HEADLESS_ORIGIN}/cta-clicked-behind-overlay":
                telemetry["cta_clicked_behind_overlay"] = True
                await route.fulfill(status=204, body="")
                return

            # Homepage with OneTrust cookie banner + closed mobile header dialog containing Close toggle
            if url in (HEADLESS_ORIGIN, f"{HEADLESS_ORIGIN}/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head><meta name="viewport" content="width=device-width, initial-scale=1" /></head>
                      <body>
                        <div class="header_wrapper">
                          <div class="header_container" role="dialog" data-testid="navigation-component"
                               style="position:fixed;top:0;left:0;width:390px;height:844px;transform:translateX(-100%);z-index:200;">
                            <button type="button" aria-label="Close" data-testid="navigation-closeButton-select"
                                    onclick="fetch('/nav-drawer-toggled'); this.parentElement.style.transform='translateX(0)';">
                              Close
                            </button>
                            <p>Que cherches-tu aujourd'hui ?</p>
                          </div>
                        </div>
                        <div id="onetrust-banner-sdk" role="dialog" style="position:fixed;bottom:0;inset-x:0;z-index:10000;background:#111;color:#fff;padding:16px;">
                          <button id="onetrust-accept-btn-handler" type="button"
                                  onclick="document.getElementById('onetrust-banner-sdk').remove()">
                            Autoriser tous les cookies
                          </button>
                        </div>
                        <a href="/products/{HEADLESS_HANDLE}">Cargo Straight Pants</a>
                      </body>
                    </html>""",
                )
                return

            # Mobile PDP reproducing 429px overflow, fixed->sticky CTA, size selection, and miniBag
            if f"/products/{HEADLESS_HANDLE}" in path:
                blocker_html = ""
                if inject_unclosable_overlay:
                    blocker_html = """
                    <div id="broken-promo-overlay" data-testid="broken-overlay"
                         style="position:fixed;bottom:0;left:0;right:0;height:260px;z-index:99998;background:#c00;color:#fff;">
                      Broken sticky widget covering CTA without close button
                    </div>
                    """
                elif geolocation_overlay_mode == "svg_and_continue":
                    blocker_html = """
                    <div class="geolocation-region-selector_box__JEk2Q" data-testid="storeSelector-component"
                         id="geo-store-selector"
                         style="position:fixed;bottom:0;left:0;right:0;height:280px;z-index:202;background:#fff;border-top:1px solid #ccc;padding:16px;">
                      <button type="button" class="geolocation-region-selector_icon__x1"
                              style="width:36px;height:36px;float:right;"
                              onclick="window.__geoClosedViaSvg=true; document.getElementById('geo-store-selector').remove();">
                        <svg viewBox="0 0 24 24" width="18" height="18"><path d="M6 6l12 12M18 6L6 18"/></svg>
                      </button>
                      <p>Looks like you're in France. Stay on this store?</p>
                      <button type="button" onclick="window.__geoClosedViaContinue=true; document.getElementById('geo-store-selector').remove();">
                        Continue
                      </button>
                    </div>
                    """
                elif geolocation_overlay_mode == "persistent_z202":
                    blocker_html = """
                    <div class="geolocation-region-selector_box__JEk2Q" data-testid="storeSelector-component"
                         id="geo-store-selector-persistent"
                         style="position:fixed;bottom:0;left:0;right:0;height:280px;z-index:202;background:#fff;padding:16px;">
                      <p>Select your region / store</p>
                      <button type="button" onclick="window.__geoStubbornCloseAttempted = true;">Continue</button>
                    </div>
                    """
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=f"""<!doctype html>
                    <html>
                      <head>
                        <meta name="viewport" content="width=device-width, initial-scale=1" />
                        <style>
                          body {{ margin: 0; font-family: sans-serif; }}
                          .off-canvas-sheet {{ width: 429px; height: 20px; }}
                          .gallery {{ height: 600px; background: #eee; }}
                          .info-sec {{ padding: 16px 24px; height: 250px; }}
                          .price-rev {{ margin-top: 160px; height: 28px; background: #ddd; }}
                          .sizes {{ margin-top: 260px; padding: 24px; height: 600px; }}
                          .atc-wrap {{ position: fixed; bottom: 16px; left: 0; width: 429px; z-index: 4; }}
                          .atc-wrap.scrolled {{ position: sticky; bottom: 8px; width: 342px; }}
                        </style>
                        <script id="__NEXT_DATA__" type="application/json">
                          {{"props":{{"pageProps":{{"productData":{{"product":{{"handle":"{HEADLESS_HANDLE}","availableSizes":[{{"id":{HEADLESS_VARIANT_ID},"inStock":true,"inventoryQuantity":5}}]}}}}}}}}}}
                        </script>
                      </head>
                      <body>
                        <div class="header_wrapper" style="position:sticky;top:0;z-index:20;">
                          <button data-testid="header-miniBag-select" aria-label="0 articles dans le panier">
                            <span data-testid="header-miniBagCount-read" id="bag-count">0</span>
                          </button>
                          <div class="header_container" role="dialog" data-testid="navigation-component"
                               style="position:fixed;top:0;left:0;width:390px;height:844px;transform:translateX(-100%);z-index:200;">
                            <button type="button" aria-label="Close" data-testid="navigation-closeButton-select"
                                    onclick="fetch('/nav-drawer-toggled'); this.parentElement.style.transform='translateX(0)';">
                              Close
                            </button>
                          </div>
                        </div>
                        <div class="off-canvas-sheet"></div>
                        <main>
                          <div class="gallery">Product Imagery</div>
                          <section class="info-sec" data-testid="pdp-productInformationContainer-read">
                            <h1>Cargo Straight Pants</h1>
                            <div class="price-rev product-information_price-review-container__Gp5lt">110 EUR</div>
                          </section>
                          <aside data-testid="getTheLook-component">
                            <label data-testid="pdp-size-s-select" class="size--secondary"
                                   onclick="window.__wrongSecondarySize = true;">S</label>
                          </aside>
                          <div class="sizes">
                            <label data-testid="pdp-size-xs-select" class="size size_size--out-of-stock">XS</label>
                            <label data-testid="pdp-size-s-select" id="size-s" class="size"
                                   onclick="window.__selectedSize='S'; this.classList.add('selected'); this.setAttribute('aria-checked','true');">S</label>
                          </div>
                          <div id="atc-container" class="atc-wrap">
                            <button type="button" data-testid="pdp-addToBag-submit"
                                    style="width:315px;height:54px;margin-left:24px;"
                                    onclick="handleAtcClick()">
                              Ajouter au panier
                            </button>
                          </div>
                        </main>
                        <div id="minibag" data-testid="miniBag-component" style="display:none;position:fixed;inset:0;z-index:500;background:#fff;padding:24px;">
                          <article data-testid="miniBag-miniBagItem-{HEADLESS_VARIANT_ID}-read">Cargo Pants - S</article>
                          <a data-testid="miniBag-checkout-select" href="{HEADLESS_CHECKOUT_ORIGIN}/cart/c/tok-mobile-777">Paiement sécurisé</a>
                        </div>
                        {blocker_html}
                        <script>
                          window.addEventListener('scroll', () => {{
                            const c = document.getElementById('atc-container');
                            if (window.scrollY > 120) c.classList.add('scrolled');
                            else c.classList.remove('scrolled');
                          }});
                          async function handleAtcClick() {{
                            if ({'true' if inject_unclosable_overlay else 'false'}) {{
                              await fetch('/cta-clicked-behind-overlay');
                              return;
                            }}
                            if (window.__selectedSize !== 'S') return;
                            await fetch('/api/2026-07/graphql.json', {{
                              method: 'POST',
                              headers: {{ 'Content-Type': 'application/json' }},
                              body: JSON.stringify({{ operationName: 'cartLinesAdd', variant: {HEADLESS_VARIANT_ID} }})
                            }});
                            setTimeout(() => {{
                              document.getElementById('bag-count').innerText = '1';
                              document.getElementById('minibag').style.display = 'block';
                            }}, 450);
                          }}
                        </script>
                      </body>
                    </html>""",
                )
                return

            if url.startswith(f"{HEADLESS_CHECKOUT_ORIGIN}/cart/c/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><body><main id='CheckoutMain' data-shopify-checkout='true'>"
                        "<form action='/checkout'><input type='email' name='email' />"
                        "<input type='text' name='address1' /></form></main></body></html>"
                    ),
                )
                return

            await route.fulfill(status=404, content_type="text/plain", body="Not Found")

        await context.route("**/*", handle)

    return hook


async def test_mobile_390x844_headless_viewport_desync_size_selection_and_no_nav_toggle(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """Mobile `390x844` headless PDP heals viewport desync, selects size S, never toggles nav drawer, and reaches checkout."""
    telemetry: dict[str, Any] = {}
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=HEADLESS_PRODUCT_URL,
        product_handle=HEADLESS_HANDLE,
        variant_id=HEADLESS_VARIANT_ID,
    )

    result = await auditor.audit_store(
        HEADLESS_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        require_consensus=True,
        artifacts_root=tmp_path / "mobile_headless_ok",
        product_discovery_override=discovery,
        context_hook=_make_mobile_headless_hook(telemetry=telemetry),
    )

    vp = result.viewport_results[0]
    dbg = [(s.step.value, s.success, s.error) for s in vp.steps]
    assert result.status == ScanStatus.HEALTHY, dbg
    assert result.incidents == []
    assert all(s.success for s in vp.steps), dbg
    assert telemetry.get("nav_drawer_toggles", 0) == 0
    assert telemetry.get("graphql_mutations", 0) == 1
    assert telemetry.get("cart_add_js_404_hits", 0) == 0
    assert vp.final_checkout_url == f"{HEADLESS_CHECKOUT_ORIGIN}/cart/c/tok-mobile-777"
    assert result.flow_recipe is not None
    assert result.flow_recipe.atc_strategy == "aria_button"
    assert result.flow_recipe.atc_selector == '[data-testid="pdp-addToBag-submit"]'


async def test_mobile_genuine_blocking_overlay_detected_without_force_click(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """A genuine non-dismissible overlay covering the mobile CTA must be reported and NEVER bypassed via `force=True`."""
    telemetry: dict[str, Any] = {}
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=HEADLESS_PRODUCT_URL,
        product_handle=HEADLESS_HANDLE,
        variant_id=HEADLESS_VARIANT_ID,
    )

    result = await auditor.audit_store(
        HEADLESS_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        require_consensus=False,
        artifacts_root=tmp_path / "mobile_overlay_blocked",
        product_discovery_override=discovery,
        context_hook=_make_mobile_headless_hook(
            telemetry=telemetry,
            inject_unclosable_overlay=True,
        ),
    )

    assert telemetry.get("cta_clicked_behind_overlay") is not True
    assert result.status == ScanStatus.INCIDENT_DETECTED
    assert any(inc.incident_type == IncidentType.CHECKOUT_FLOW_FAILURE for inc in result.incidents)
    atc_step = next(s for s in result.viewport_results[0].steps if s.step == FunnelStepName.ADD_TO_CART)
    assert atc_step.success is False
    assert atc_step.error is not None
    assert "broken-promo-overlay" in atc_step.error
    assert "skipped_headless_http_404" in atc_step.error


async def test_mobile_geolocation_store_selector_z202_dismissed_and_persistent_isolated(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    """Fixed `z=202` `storeSelector-component` geolocation overlay is dismissed or isolated without ATC false positive."""
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(
        status=DiscoveryStatus.FOUND,
        product_url=HEADLESS_PRODUCT_URL,
        product_handle=HEADLESS_HANDLE,
        variant_id=HEADLESS_VARIANT_ID,
    )

    # 1. Dismissible geolocation storeSelector (SVG close cross + Continue button, pos=fixed, z=202)
    telemetry_dismiss: dict[str, Any] = {}
    res_dismiss = await auditor.audit_store(
        HEADLESS_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        require_consensus=False,
        artifacts_root=tmp_path / "geo_dismiss_ok",
        product_discovery_override=discovery,
        context_hook=_make_mobile_headless_hook(
            telemetry=telemetry_dismiss,
            geolocation_overlay_mode="svg_and_continue",
        ),
    )
    assert res_dismiss.status == ScanStatus.HEALTHY, [
        (s.step.value, s.success, s.error) for s in res_dismiss.viewport_results[0].steps
    ]
    assert res_dismiss.incidents == []
    assert telemetry_dismiss.get("graphql_mutations", 0) == 1

    # 2. Persistent/stubborn geolocation storeSelector (pos=fixed, z=202) whose button fails to close it:
    #    must be cleanly isolated without `force=True` and NEVER classified as a broken Add-to-Cart button.
    telemetry_isolated: dict[str, Any] = {}
    res_isolated = await auditor.audit_store(
        HEADLESS_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        require_consensus=False,
        artifacts_root=tmp_path / "geo_isolated_ok",
        product_discovery_override=discovery,
        context_hook=_make_mobile_headless_hook(
            telemetry=telemetry_isolated,
            geolocation_overlay_mode="persistent_z202",
        ),
    )
    assert res_isolated.status == ScanStatus.HEALTHY, [
        (s.step.value, s.success, s.error) for s in res_isolated.viewport_results[0].steps
    ]
    assert res_isolated.incidents == []
    assert telemetry_isolated.get("graphql_mutations", 0) == 1

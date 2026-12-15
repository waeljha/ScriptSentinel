"""Unit and Playwright E2E regression tests for the `kalos-france.com` audit fixes.

Covers:
1. Checkout page embedding `checkout.pci.shopifyinc.com`, `extensions.shopifycdn.com`,
   `www.paypal.com`, `pay.google.com` (and third-party iframes) -> `checkout_hijack_detected=False`.
2. Main-frame redirect to `https://malicious-pay.com/checkout` -> `checkout_hijack_detected=True`
   with `hijack_target_host == "malicious-pay.com"` (never `"unknown"`).
3. Exclusion of `cdn.shopify.com`, deduplication of multi-script apps (`trustpilot.com` 3 scripts -> 1 app),
   and `EMPTY_SHA256` / 0-byte payload handling (`sha256 is None`).
4. Strict single-source-of-truth consistency between `broken_scripts_count`, `incidents`,
   and deterministic diagnostic summaries.
"""

from __future__ import annotations

from pathlib import Path

from playwright.async_api import BrowserContext, Route

from app.scanner.analyzer import (
    deduplicate_deprecated_script_tags,
    reconcile_store_audit,
)
from app.scanner.audit_store import BrowserManager, StoreAuditor
from app.scanner.models import (
    EMPTY_SHA256,
    CapturedScript,
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ScanStatus,
    StoreAuditResult,
    ViewportProfile,
    ViewportScanResult,
)
from app.scanner.product_finder import DiscoveryStatus, ProductDiscoveryResult
from app.scanner.ssrf_guard import SSRFGuard
from app.services.ai_diagnostics import build_deterministic_diagnostic

KALOS_ORIGIN = "https://kalos-france.com"
KALOS_PRODUCT = f"{KALOS_ORIGIN}/products/creme-hydratante"


async def _mock_public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


async def test_checkout_with_pci_shopifycdn_paypal_and_googlepay_iframes_is_never_flagged_as_hijack(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=KALOS_PRODUCT)

    iframe_hits: list[str] = []

    async def hook(context: BrowserContext) -> None:
        async def handler(route: Route) -> None:
            url = route.request.url
            if any(
                host in url
                for host in (
                    "checkout.pci.shopifyinc.com",
                    "extensions.shopifycdn.com",
                    "www.paypal.com",
                    "pay.google.com",
                    "sandbox-pixel.external-analytics.io",
                )
            ):
                iframe_hits.append(url)
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="<html><body>Embedded Checkout Subframe</body></html>",
                )
                return

            if url in (KALOS_ORIGIN, f"{KALOS_ORIGIN}/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body='<html><body><a href="/products/creme-hydratante">Produit</a></body></html>',
                )
                return

            if "/products/creme-hydratante" in url:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><body>"
                        '<form action="/cart/add" onsubmit="event.preventDefault(); window.location.href=\'/cart\';">'
                        '<button type="submit" name="add">Ajouter au panier</button>'
                        "</form></body></html>"
                    ),
                )
                return

            if url.endswith("/cart"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><body>"
                        f'<a href="{KALOS_ORIGIN}/checkouts/cn/kalos123" data-checkout-button="true">Commander</a>'
                        "</body></html>"
                    ),
                )
                return

            if "/checkouts/cn/kalos123" in url:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="""<!doctype html>
                    <html>
                      <body>
                        <h1>Shopify Checkout</h1>
                        <iframe src="https://checkout.pci.shopifyinc.com/card-fields"></iframe>
                        <iframe src="https://extensions.shopifycdn.com/web-pixel-sandbox"></iframe>
                        <iframe src="https://www.paypal.com/sdk/express-button"></iframe>
                        <iframe src="https://pay.google.com/gp/p/ui/pay"></iframe>
                        <iframe src="https://sandbox-pixel.external-analytics.io/frame"></iframe>
                      </body>
                    </html>""",
                )
                return

            await route.fulfill(status=200, content_type="text/plain", body="ok")

        await context.route("**/*", handler)

    result = await auditor.audit_store(
        KALOS_ORIGIN,
        viewports=(ViewportProfile.DESKTOP,),
        artifacts_root=tmp_path,
        product_discovery_override=discovery,
        context_hook=hook,
    )

    assert len(iframe_hits) >= 4
    assert result.checkout_hijack_detected is False
    assert result.hijack_target_host is None
    assert result.status == ScanStatus.HEALTHY
    assert not any(
        inc.incident_type == IncidentType.CHECKOUT_HIJACKING for inc in result.incidents
    )


async def test_main_frame_redirect_to_malicious_pay_records_exact_target_host(
    shared_browser_manager: BrowserManager,
    tmp_path: Path,
) -> None:
    auditor = StoreAuditor(
        browser_manager=shared_browser_manager,
        ssrf_guard=SSRFGuard(dns_resolver=_mock_public_dns),
    )
    discovery = ProductDiscoveryResult(status=DiscoveryStatus.FOUND, product_url=KALOS_PRODUCT)

    async def hook(context: BrowserContext) -> None:
        async def handler(route: Route) -> None:
            url = route.request.url
            if url in (KALOS_ORIGIN, f"{KALOS_ORIGIN}/"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body='<html><body><a href="/products/creme-hydratante">Produit</a></body></html>',
                )
                return
            if "/products/creme-hydratante" in url:
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><body>"
                        '<form action="/cart/add" onsubmit="event.preventDefault(); window.location.href=\'/cart\';">'
                        '<button type="submit" name="add">Ajouter au panier</button>'
                        "</form></body></html>"
                    ),
                )
                return
            if url.endswith("/cart"):
                await route.fulfill(
                    status=200,
                    content_type="text/html",
                    body=(
                        "<html><body>"
                        '<button name="checkout" onclick="window.location.href=\'/go-checkout\'">Commander</button>'
                        "</body></html>"
                    ),
                )
                return
            if url.endswith("/go-checkout"):
                await route.fulfill(
                    status=302,
                    headers={"Location": "https://malicious-pay.com/checkout"},
                    body="",
                )
                return
            await route.fulfill(status=200, content_type="text/html", body="<h1>Attacker</h1>")

        await context.route("**/*", handler)

    result = await auditor.audit_store(
        KALOS_ORIGIN,
        viewports=(ViewportProfile.MOBILE,),
        artifacts_root=tmp_path,
        product_discovery_override=discovery,
        context_hook=hook,
    )

    assert result.checkout_hijack_detected is True
    assert result.hijack_target_host == "malicious-pay.com"
    assert result.hijack_target_host != "unknown"

    hijack_inc = next(
        inc for inc in result.incidents if inc.incident_type == IncidentType.CHECKOUT_HIJACKING
    )
    assert hijack_inc.evidence["hijack_target_host"] == "malicious-pay.com"
    assert hijack_inc.evidence["hostname"] == "malicious-pay.com"

    diag = build_deterministic_diagnostic(result, result.incidents)
    assert "malicious-pay.com" in diag.executive_summary
    assert "malicious-pay.com" in diag.root_cause
    assert "unknown" not in diag.executive_summary.lower()
    assert "unknown" not in diag.root_cause.lower()


def test_script_tags_exclude_cdn_shopify_deduplicate_trustpilot_and_nullify_empty_sha256() -> None:
    valid_hash = "b" * 64
    scripts = [
        # Native Shopify script with ?shop= -> MUST be ignored completely
        CapturedScript(
            url="https://cdn.shopify.com/shopifycloud/trekkie.storefront.min.js?shop=kalos-france.myshopify.com",
            hostname="cdn.shopify.com",
            status_code=200,
            sha256=valid_hash,
            size_bytes=24000,
            is_third_party=True,  # even if misflagged upstream, analyzer must strip it
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            viewport=ViewportProfile.MOBILE,
        ),
        # 3 Trustpilot scripts across different subdomains, one with 0-byte EMPTY_SHA256
        CapturedScript(
            url="https://ecommplugins-scripts.trustpilot.com/v2.1/tp.js?shop=kalos-france.myshopify.com",
            hostname="ecommplugins-scripts.trustpilot.com",
            status_code=200,
            sha256=EMPTY_SHA256,
            size_bytes=0,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            viewport=ViewportProfile.MOBILE,
        ),
        CapturedScript(
            url="https://widget.trustpilot.com/bootstrap/v5/tp.widget.bootstrap.min.js?shop=kalos-france.myshopify.com",
            hostname="widget.trustpilot.com",
            status_code=200,
            sha256=valid_hash,
            size_bytes=18500,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            app_name="Trustpilot",
            viewport=ViewportProfile.MOBILE,
        ),
        CapturedScript(
            url="https://invitejs.trustpilot.com/tp.min.js?shop=kalos-france.myshopify.com",
            hostname="invitejs.trustpilot.com",
            status_code=200,
            sha256=EMPTY_SHA256,
            size_bytes=0,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            viewport=ViewportProfile.DESKTOP,
        ),
        # 2 Loyoly scripts with 0-byte empty payload
        CapturedScript(
            url="https://assets.loyoly.io/sdk.js?shop=kalos-france.myshopify.com",
            hostname="assets.loyoly.io",
            status_code=200,
            sha256=EMPTY_SHA256,
            size_bytes=0,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            viewport=ViewportProfile.MOBILE,
        ),
        CapturedScript(
            url="https://widget.loyoly.io/launcher.js?shop=kalos-france.myshopify.com",
            hostname="widget.loyoly.io",
            status_code=200,
            sha256=EMPTY_SHA256,
            size_bytes=0,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="kalos-france.myshopify.com",
            viewport=ViewportProfile.DESKTOP,
        ),
    ]

    # Validator on CapturedScript immediately turns EMPTY_SHA256 into None
    assert scripts[1].sha256 is None
    assert scripts[4].sha256 is None

    apps = deduplicate_deprecated_script_tags(scripts, store_domain="kalos-france.com")
    assert len(apps) == 2  # Trustpilot + loyoly.io (cdn.shopify.com excluded!)

    by_root = {app.root_domain: app for app in apps}
    assert "shopify.com" not in by_root

    tp_app = by_root["trustpilot.com"]
    assert tp_app.app_name == "Trustpilot"
    assert tp_app.scripts_count == 3
    assert len(tp_app.script_urls) == 3
    assert tp_app.sha256 == valid_hash

    loyoly_app = by_root["loyoly.io"]
    assert loyoly_app.scripts_count == 2
    assert loyoly_app.sha256 is None  # Both payloads were EMPTY_SHA256 -> None


def test_broken_scripts_single_source_of_truth_consistency() -> None:
    # Case 1: Transient mobile network failure (status_code=None) succeeded on desktop (200 OK)
    # -> broken_scripts_count MUST be 0, zero broken-script incidents, zero "0 broken..." diagnostic
    script_url = "https://assets.loyoly.io/widget.js"
    mobile_vp = ViewportScanResult(
        viewport=ViewportProfile.MOBILE,
        width=390,
        height=844,
        status=ScanStatus.INCIDENT_DETECTED,
        store_url="https://kalos-france.com/",
        scripts=[
            CapturedScript(
                url=script_url,
                hostname="assets.loyoly.io",
                status_code=None,
                is_third_party=True,
                is_broken=True,
                failure_reason="net::ERR_CONNECTION_RESET",
                viewport=ViewportProfile.MOBILE,
            )
        ],
        incidents=[
            DetectedIncident(
                incident_type=IncidentType.BROKEN_THIRD_PARTY_SCRIPT,
                severity=IncidentSeverity.MEDIUM,
                title="1 Broken Third-Party Script(s) Detected",
                description="Transient failure",
                viewport=ViewportProfile.MOBILE,
                evidence={"scripts": []},
            )
        ],
    )
    desktop_vp = ViewportScanResult(
        viewport=ViewportProfile.DESKTOP,
        width=1280,
        height=800,
        status=ScanStatus.HEALTHY,
        store_url="https://kalos-france.com/",
        scripts=[
            CapturedScript(
                url=script_url,
                hostname="assets.loyoly.io",
                status_code=200,
                sha256="c" * 64,
                size_bytes=4200,
                is_third_party=True,
                is_broken=False,
                viewport=ViewportProfile.DESKTOP,
            )
        ],
    )
    reconciled_clean = reconcile_store_audit(
        StoreAuditResult(
            store_url="https://kalos-france.com/",
            store_domain="kalos-france.com",
            status=ScanStatus.INCIDENT_DETECTED,
            viewport_results=[mobile_vp, desktop_vp],
            incidents=mobile_vp.incidents,
        )
    )
    assert len(reconciled_clean.broken_scripts) == 0
    assert not any(
        inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT
        for inc in reconciled_clean.incidents
    )
    assert reconciled_clean.status == ScanStatus.HEALTHY

    # Even if build_deterministic_diagnostic is called with a non-broken incident + 0 broken scripts,
    # it must NEVER output "0 broken third-party script(s)" or include cdn.shopify.com in affected_apps
    other_inc = DetectedIncident(
        incident_type=IncidentType.DUPLICATE_JQUERY,
        severity=IncidentSeverity.MEDIUM,
        title="Duplicate jQuery",
        description="Two jQuery versions loaded.",
        viewport=ViewportProfile.MOBILE,
        evidence={"hostname": "cdn.shopify.com"},
    )
    stale_broken_inc = DetectedIncident(
        incident_type=IncidentType.BROKEN_THIRD_PARTY_SCRIPT,
        severity=IncidentSeverity.MEDIUM,
        title="1 Broken Third-Party Script(s) Detected",
        description="Orphan incident without URL",
        viewport=ViewportProfile.MOBILE,
        evidence={"scripts": []},
    )
    diag = build_deterministic_diagnostic(
        reconciled_clean.model_copy(update={"duplicate_jquery_detected": True}),
        [other_inc, stale_broken_inc],
    )
    assert "0 broken third-party script" not in diag.executive_summary
    assert "broken third-party script" not in diag.executive_summary.lower()
    assert "cdn.shopify.com" not in diag.affected_apps

    # Case 2: Real HTTP 404 broken script -> count == 1, incident present with url, status_code, failure_reason, device
    broken_vp = ViewportScanResult(
        viewport=ViewportProfile.MOBILE,
        width=390,
        height=844,
        status=ScanStatus.INCIDENT_DETECTED,
        store_url="https://kalos-france.com/",
        scripts=[
            CapturedScript(
                url="https://cdn.old-app.io/orphan.js",
                hostname="cdn.old-app.io",
                status_code=404,
                is_third_party=True,
                is_broken=True,
                viewport=ViewportProfile.MOBILE,
            )
        ],
    )
    reconciled_broken = reconcile_store_audit(
        StoreAuditResult(
            store_url="https://kalos-france.com/",
            store_domain="kalos-france.com",
            viewport_results=[broken_vp],
        )
    )
    assert len(reconciled_broken.broken_scripts) == 1
    broken_incidents = [
        inc
        for inc in reconciled_broken.incidents
        if inc.incident_type == IncidentType.BROKEN_THIRD_PARTY_SCRIPT
    ]
    assert len(broken_incidents) == 1
    ev_script = broken_incidents[0].evidence["scripts"][0]
    assert ev_script["url"] == "https://cdn.old-app.io/orphan.js"
    assert ev_script["status_code"] == 404
    assert ev_script["failure_reason"] == "HTTP 404"
    assert ev_script["device"] == "mobile"

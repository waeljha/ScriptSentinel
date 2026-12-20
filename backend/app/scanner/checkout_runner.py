"""Self-healing Shopify checkout runner façade & standalone CLI entrypoint.

Re-exports modular scanner sub-components (`< 350` lines per file):
- `flow_repository.py`: `FlowRepository`, `InMemoryFlowRepository`, `SQLAlchemyFlowRepository`
- `catalog_discovery.py`: DOM catalog fallback & PDP variant discovery
- `cart_verifier.py`: mobile `visualViewport`/`elementFromPoint` hit-test diagnostics & cart verification
- `add_to_cart.py`: 4-stage self-healing Add-to-Cart cascade (Liquid & Headless Storefront API)
- `checkout_verification.py`: Checkout destination whitelist & delivery/payment DOM/CDP verification
- `checkout_navigation.py`: 2-stage Checkout navigation (`drawer/cart` within 4s -> `/checkout`)
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from app.scanner.add_to_cart import (
    ATC_ARIA_NAME_RE,
    SHOPIFY_FORM_SUBMIT_SELECTOR,
    AddToCartOutcome,
    add_to_cart_self_healing,
)
from app.scanner.cart_verifier import (
    CartStateProof,
    HeadlessCartMutationTracker,
    read_cart_badge_count,
    verify_cart_state,
)
from app.scanner.catalog_discovery import (
    discover_product_from_catalog_dom,
    extract_handle_and_variant_from_url,
    list_catalog_dom_candidates,
    resolve_available_variant_on_product_page,
)
from app.scanner.checkout_navigation import (
    CHECKOUT_CSS_SELECTORS,
    CHECKOUT_ROLE_TEXT_RE,
    CheckoutNavigationOutcome,
    reach_checkout_self_healing,
)
from app.scanner.checkout_verification import (
    CheckoutDomVerification,
    is_legitimate_checkout_destination,
    verify_checkout_dom_and_state,
)
from app.scanner.cta_hit_test import (
    HitTestDiagnosis,
    click_cta_without_force,
    diagnose_cta_hit_test,
    realign_document_scroll_for_cta,
)
from app.scanner.flow_repository import (
    FlowRepository,
    InMemoryFlowRepository,
    SQLAlchemyFlowRepository,
)
from app.scanner.models import ScanStatus, ViewportProfile
from app.scanner.product_finder import find_available_product

__all__ = [
    "ATC_ARIA_NAME_RE",
    "CHECKOUT_CSS_SELECTORS",
    "CHECKOUT_ROLE_TEXT_RE",
    "SHOPIFY_FORM_SUBMIT_SELECTOR",
    "AddToCartOutcome",
    "CartStateProof",
    "CheckoutDomVerification",
    "CheckoutNavigationOutcome",
    "FlowRepository",
    "HeadlessCartMutationTracker",
    "HitTestDiagnosis",
    "InMemoryFlowRepository",
    "SQLAlchemyFlowRepository",
    "add_to_cart_self_healing",
    "click_cta_without_force",
    "diagnose_cta_hit_test",
    "discover_product_from_catalog_dom",
    "extract_handle_and_variant_from_url",
    "is_legitimate_checkout_destination",
    "list_catalog_dom_candidates",
    "reach_checkout_self_healing",
    "read_cart_badge_count",
    "realign_document_scroll_for_cta",
    "resolve_available_variant_on_product_page",
    "run_cli_audit",
    "verify_cart_state",
    "verify_checkout_dom_and_state",
]


async def run_cli_audit(
    shop_url: str,
    *,
    viewports: tuple[ViewportProfile, ...] = (ViewportProfile.DESKTOP,),
    headless: bool = True,
    artifacts_dir: Path | None = None,
) -> int:
    """Execute a live self-healing checkout audit from the CLI and print step-by-step telemetry."""
    from app.config import get_settings
    from app.scanner.audit_store import BrowserManager, StoreAuditor

    base_settings = get_settings()
    settings = base_settings.model_copy(update={"playwright_headless": headless})
    flow_repo = InMemoryFlowRepository()
    browser_manager = BrowserManager(
        headless=headless,
        recycle_after_runs=settings.browser_recycle_after_runs,
    )
    auditor = StoreAuditor(
        settings=settings,
        browser_manager=browser_manager,
        flow_repository=flow_repo,
    )

    print("=" * 84)
    print(f"[ScriptSentinel Self-Healing Checkout Runner] Target: {shop_url}")
    print("=" * 84)

    try:
        validated = await auditor._ssrf_guard.validate_url(shop_url)
        print(
            f"[1/6] SSRF & DNS Validation : PASS -> origin={validated.origin} "
            f"ips={list(validated.resolved_ips)}"
        )

        discovery = await find_available_product(
            validated.origin,
            ssrf_guard=auditor._ssrf_guard,
            limit=50,
        )
        print(
            f"[2/6] Product Discovery     : status={discovery.status.value} "
            f"handle={discovery.product_handle} variant_id={discovery.variant_id} "
            f"url={discovery.product_url or '(DOM catalog fallback)'} "
            f"reason={discovery.reason or 'available=True match'}"
        )

        result = await auditor.audit_store(
            shop_url,
            viewports=viewports,
            require_consensus=True,
            keep_video_always=False,
            artifacts_root=artifacts_dir,
            product_discovery_override=discovery,
        )

        print(f"[3/6] Overall Scan Status   : {result.status.value.upper()} ({result.duration_ms} ms)")
        print(
            f"      Consensus Re-tested   : {result.consensus_retested} "
            f"(confirmed={result.consensus_confirmed})"
        )
        print(f"      Product Used          : {result.product_used_url}")

        for vp in result.viewport_results:
            print("-" * 84)
            print(
                f"[4/6] Viewport {vp.viewport.value.upper()} ({vp.width}x{vp.height}) "
                f"-> status={vp.status.value} duration={vp.duration_ms}ms"
            )
            for idx, step in enumerate(vp.steps, start=1):
                state = "OK" if step.success else "FAIL"
                err_suffix = f" | error={step.error}" if step.error else ""
                print(
                    f"      Step {idx} [{step.step.value:<11}] : {state:<4} "
                    f"({step.duration_ms:>5} ms) -> {step.url}{err_suffix}"
                )
            print(f"      Final Checkout URL    : {vp.final_checkout_url}")
            print(f"      Redirect Chain Hops   : {len(vp.checkout_redirect_chain)}")
            for hop in vp.checkout_redirect_chain:
                print(
                    f"        -> [{hop.status_code or 'nav'}] {hop.url} "
                    f"(whitelisted={hop.whitelisted}: {hop.reason})"
                )
            print(f"      Captured JS Errors    : {len(vp.js_errors)}")

        memorized = await flow_repo.get_recipe(result.store_domain)
        print("-" * 84)
        print(
            f"[5/6] Memorized Flow Recipe : "
            f"{json.dumps(memorized.model_dump(mode='json'), ensure_ascii=False) if memorized else 'None'}"
        )
        checkout_failures = [
            inc for inc in result.incidents if inc.incident_type.value == "checkout_flow_failure"
        ]
        print(
            f"[6/6] Checkout Accessibility: "
            f"{'ACCESSIBLE (ZERO FALSE POSITIVE)' if not checkout_failures and result.status != ScanStatus.ERROR else 'FAILED'}"
        )
        if result.incidents:
            print(f"      Non-blocking Audit Findings ({len(result.incidents)}):")
            for inc in result.incidents:
                print(f"        - [{inc.severity.value.upper()}] {inc.incident_type.value}: {inc.title}")
        print("=" * 84)
        return 0 if not checkout_failures else 1
    finally:
        await auditor.close()
        await browser_manager.close()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="ScriptSentinel Self-Healing Shopify Checkout Scanner CLI"
    )
    parser.add_argument("shop_url", help="HTTPS URL of the Shopify store to scan")
    parser.add_argument(
        "--viewport",
        choices=["desktop", "mobile", "both"],
        default="desktop",
        help="Viewport profile(s) to execute (default: desktop)",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Launch Chromium in headed (visible) mode for debugging",
    )
    return parser.parse_args()


if __name__ == "__main__":
    cli_args = _parse_args()
    if cli_args.viewport == "both":
        vps: tuple[ViewportProfile, ...] = (ViewportProfile.MOBILE, ViewportProfile.DESKTOP)
    elif cli_args.viewport == "mobile":
        vps = (ViewportProfile.MOBILE,)
    else:
        vps = (ViewportProfile.DESKTOP,)
    raise SystemExit(
        asyncio.run(run_cli_audit(cli_args.shop_url, viewports=vps, headless=not cli_args.headed))
    )

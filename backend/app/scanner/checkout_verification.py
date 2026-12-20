"""Destination URL whitelist and DOM/CDP form verification for Shopify Checkout."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Response

from app.scanner.cdp_collector import CDPExceptionTracker
from app.scanner.models import FunnelStepName
from app.scanner.ssrf_guard import is_bot_challenge, is_checkout_url_whitelisted


@dataclass(slots=True)
class CheckoutDomVerification:
    """Objective verification of final Checkout URL, delivery/payment DOM, and fatal CDP exceptions."""

    reached: bool
    final_url: str
    whitelisted: bool
    legitimate_checkout_url: bool
    has_delivery_or_payment_form: bool
    fatal_cdp_error: str | None = None
    bot_challenge: bool = False
    reason: str = ""


def is_legitimate_checkout_destination(final_url: str, store_domain: str) -> tuple[bool, bool, str]:
    """Return `(whitelisted, is_checkout_destination, reason)` for a settled Checkout URL."""
    if not final_url or final_url.startswith("about:"):
        return False, False, "Empty or blank final checkout URL."

    whitelisted, reason = is_checkout_url_whitelisted(final_url, store_domain)
    if not whitelisted:
        return False, False, reason

    parsed = urlparse(final_url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = (parsed.path or "/").lower()

    if path.rstrip("/") == "/cart" or "/password" in path or "/products/" in path:
        return True, False, f"Navigation settled on non-checkout storefront path '{path}'."

    is_core_checkout_host = (
        host in {"checkout.shopify.com", "pay.shopify.com", "shop.app", "checkout.stripe.com"}
        or host.endswith(".shop.app")
    )
    has_checkouts_path = "/checkouts/" in path or path.startswith("/checkout")
    is_checkout_subdomain = host.startswith("checkout.") or ".checkout." in host

    if is_core_checkout_host or has_checkouts_path or is_checkout_subdomain:
        return True, True, reason

    return True, False, f"URL '{final_url}' is whitelisted but does not match a Shopify checkout path."


async def verify_checkout_dom_and_state(
    page: Page,
    *,
    store_domain: str,
    last_response: Response | None,
    cdp_tracker: CDPExceptionTracker | None,
) -> CheckoutDomVerification:
    """Verify final Checkout URL, delivery/payment DOM rendering, anti-bot state, and fatal CDP errors."""
    final_url = page.url
    status_code = last_response.status if last_response is not None else None
    headers = dict(last_response.headers) if last_response is not None else {}

    try:
        html_snippet = (await page.content())[:8192]
    except PlaywrightError:
        html_snippet = ""

    if is_bot_challenge(
        status_code=status_code,
        headers=headers,
        body_snippet=html_snippet,
        strict_http_block=True,
    ):
        return CheckoutDomVerification(
            reached=False,
            final_url=final_url,
            whitelisted=True,
            legitimate_checkout_url=False,
            has_delivery_or_payment_form=False,
            bot_challenge=True,
            reason="Anti-bot challenge (403/429/Turnstile/Akamai/hCaptcha) detected on checkout.",
        )

    whitelisted, legitimate_url, url_reason = is_legitimate_checkout_destination(
        final_url, store_domain
    )
    if not whitelisted or not legitimate_url:
        return CheckoutDomVerification(
            reached=False,
            final_url=final_url,
            whitelisted=whitelisted,
            legitimate_checkout_url=legitimate_url,
            has_delivery_or_payment_form=False,
            reason=url_reason,
        )

    try:
        dom_probe: dict[str, Any] = await page.evaluate(
            """() => {
                const hasShippingOrPaymentInputs = !!document.querySelector(
                    'input[name*="email" i], input[type="email"], ' +
                    'input[name*="address" i], input[name*="firstName" i], input[name*="lastName" i], ' +
                    'input[name*="postal" i], input[autocomplete*="shipping" i], input[autocomplete*="billing" i], ' +
                    'form[action*="checkout" i], #CheckoutMain, #checkout-main, [data-shopify-checkout]'
                );
                const formCount = document.querySelectorAll('form').length;
                const inputCount = document.querySelectorAll('input, select').length;
                const bodyText = (document.body?.innerText || '').toLowerCase();
                const hasCheckoutLandmarks = (
                    /(checkout|express checkout|delivery|shipping|livraison|contact|paiement|payment)/i.test(bodyText)
                    && (document.body?.children?.length || 0) > 0
                );
                return {
                    hasForm: hasShippingOrPaymentInputs || (formCount > 0 && inputCount > 0) || hasCheckoutLandmarks,
                };
            }"""
        )
        has_form = bool(dom_probe.get("hasForm"))
    except PlaywrightError:
        has_form = False

    checkout_cdp_errors = (
        cdp_tracker.get_step_exceptions(FunnelStepName.CHECKOUT)
        if cdp_tracker is not None
        else []
    )
    fatal_cdp_error = checkout_cdp_errors[0] if (checkout_cdp_errors and not has_form) else None

    if fatal_cdp_error is not None:
        return CheckoutDomVerification(
            reached=False,
            final_url=final_url,
            whitelisted=whitelisted,
            legitimate_checkout_url=legitimate_url,
            has_delivery_or_payment_form=False,
            fatal_cdp_error=fatal_cdp_error,
            reason=f"Fatal JS runtime error on Checkout prevented form rendering: {fatal_cdp_error}",
        )

    if not has_form:
        return CheckoutDomVerification(
            reached=False,
            final_url=final_url,
            whitelisted=whitelisted,
            legitimate_checkout_url=legitimate_url,
            has_delivery_or_payment_form=False,
            reason="Checkout URL loaded without rendering delivery/payment form elements in DOM.",
        )

    return CheckoutDomVerification(
        reached=True,
        final_url=final_url,
        whitelisted=True,
        legitimate_checkout_url=True,
        has_delivery_or_payment_form=True,
        reason="Legitimate Shopify Checkout URL and delivery/payment form verified.",
    )

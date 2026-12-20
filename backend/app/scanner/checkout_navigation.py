"""2-stage self-healing Shopify Checkout navigation (`drawer/cart` within 4s -> `/checkout`)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Response

from app.scanner.cdp_collector import CDPExceptionTracker
from app.scanner.checkout_verification import (
    CheckoutDomVerification,
    verify_checkout_dom_and_state,
)
from app.scanner.cta_hit_test import click_cta_without_force
from app.scanner.models import CheckoutFlowRecipe

CHECKOUT_CSS_SELECTORS: tuple[str, ...] = (
    'a[href*="/checkout"]',
    'a[href*="/checkouts/"]',
    'a[href*="/cart/c/"]',
    'button[name="checkout"]:not([disabled])',
    'input[name="checkout"]:not([disabled])',
    '[data-checkout-button]:not([disabled])',
    '[data-testid*="checkout" i]:not([disabled])',
    'form[action*="/cart"] button[name="checkout"]:not([disabled])',
    'form[action*="/checkout"] button[type="submit"]:not([disabled])',
    '.cart__checkout-button:not([disabled])',
)

CHECKOUT_ROLE_TEXT_RE = re.compile(
    r"(checkout|check out|commander|paiement|procéder)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class CheckoutNavigationOutcome:
    """Detailed outcome of the 2-stage self-healing Checkout navigation cascade."""

    success: bool
    strategy: str | None = None
    selector: str | None = None
    final_url: str | None = None
    bot_challenge: bool = False
    hijack_detected: bool = False
    cache_failed: bool = False
    attempts_log: list[str] = field(default_factory=list)
    verification: CheckoutDomVerification | None = None
    error: str | None = None


async def _try_click_checkout_trigger_within_budget(
    page: Page,
    *,
    store_origin: str,
    record_hop: Callable[[str, int | None], bool],
    budget_seconds: float = 4.0,
) -> tuple[bool, str | None, Response | None]:
    """Search up to `budget_seconds` (4s) for a visible Checkout trigger in drawer or `/cart`."""
    deadline = time.perf_counter() + budget_seconds
    checked_cart_page = False

    while time.perf_counter() < deadline:
        for selector in CHECKOUT_CSS_SELECTORS:
            try:
                matches = page.locator(selector)
                cnt = await matches.count()
                for idx in range(min(cnt, 4)):
                    loc = matches.nth(idx)
                    if not await loc.is_visible():
                        continue
                    href = await loc.get_attribute("href")
                    if href and not record_hop(urljoin(page.url or store_origin, href), None):
                        await click_cta_without_force(page, loc, timeout_ms=2_500)
                        return True, selector, None

                    clicked_ok, _ = await click_cta_without_force(page, loc, timeout_ms=3_500)
                    if clicked_ok:
                        return True, selector, None
            except PlaywrightError:
                continue

        for role in ("link", "button"):
            try:
                role_matches = page.get_by_role(role, name=CHECKOUT_ROLE_TEXT_RE)
                cnt = await role_matches.count()
                for idx in range(min(cnt, 4)):
                    loc = role_matches.nth(idx)
                    if not await loc.is_visible():
                        continue
                    href = await loc.get_attribute("href")
                    if href and not record_hop(urljoin(page.url or store_origin, href), None):
                        try:
                            await loc.click(timeout=2_500)
                        except PlaywrightError:
                            pass
                        return True, f"role={role}", None

                    testid = await loc.get_attribute("data-testid")
                    replay_sel = f'[data-testid="{testid}"]' if testid else None
                    clicked_ok, _ = await click_cta_without_force(page, loc, timeout_ms=3_500)
                    if clicked_ok:
                        return True, replay_sel, None
            except PlaywrightError:
                continue

        remaining = deadline - time.perf_counter()
        if not checked_cart_page and remaining > 1.2 and "/cart" not in urlparse(page.url).path.lower():
            checked_cart_page = True
            try:
                await page.goto(
                    f"{store_origin}/cart",
                    wait_until="domcontentloaded",
                    timeout=max(1_500, int(remaining * 1000)),
                )
                await page.wait_for_timeout(250)
                continue
            except PlaywrightError:
                break

        await page.wait_for_timeout(250)

    return False, None, None


async def reach_checkout_self_healing(
    page: Page,
    *,
    store_origin: str,
    store_domain: str,
    record_hop: Callable[[str, int | None], bool],
    is_hijack_detected: Callable[[], bool],
    cdp_tracker: CDPExceptionTracker | None = None,
    cached_recipe: CheckoutFlowRecipe | None = None,
    settle_fn: Callable[[Page], Any] | None = None,
) -> CheckoutNavigationOutcome:
    """Execute the 2-stage self-healing Checkout navigation (`drawer/cart` within 4s -> `/checkout`)."""
    attempts_log: list[str] = []
    cache_failed = False
    last_nav_response: Response | None = None

    async def _settle(previous_url: str | None = None) -> None:
        if previous_url:
            nav_deadline = time.perf_counter() + 7.0
            while time.perf_counter() < nav_deadline:
                cur = page.url
                if cur and cur != previous_url and "/cart/c/" not in cur.lower():
                    break
                if is_hijack_detected():
                    break
                await page.wait_for_timeout(200)
        if settle_fn is not None:
            await settle_fn(page)
        else:
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=5_000)
            except PlaywrightError:
                pass
            await page.wait_for_timeout(600)

    if cached_recipe and cached_recipe.checkout_strategy:
        outcome = await _replay_cached_checkout(
            page,
            cached_recipe=cached_recipe,
            store_origin=store_origin,
            store_domain=store_domain,
            record_hop=record_hop,
            is_hijack_detected=is_hijack_detected,
            cdp_tracker=cdp_tracker,
            settle_coro=_settle,
            attempts_log=attempts_log,
        )
        if outcome is not None:
            return outcome
        cache_failed = True

    def _hijack_fail(strategy: str, log_entry: str, selector: str | None = None) -> CheckoutNavigationOutcome:
        attempts_log.append(log_entry)
        return CheckoutNavigationOutcome(
            success=False,
            strategy=strategy,
            selector=selector,
            final_url=page.url,
            hijack_detected=True,
            cache_failed=cache_failed,
            attempts_log=attempts_log,
            error="Checkout Hijacking detected: external redirect blocked.",
        )

    pre_click_url = page.url
    clicked, used_selector, nav_resp = await _try_click_checkout_trigger_within_budget(
        page, store_origin=store_origin, record_hop=record_hop, budget_seconds=4.0
    )
    if clicked:
        await _settle(pre_click_url)
        if is_hijack_detected():
            return _hijack_fail(
                "drawer_or_cart_button",
                f"step1_drawer_or_cart_button({used_selector}) -> hijack_blocked",
                used_selector,
            )
        ver = await verify_checkout_dom_and_state(
            page, store_domain=store_domain, last_response=nav_resp, cdp_tracker=cdp_tracker
        )
        attempts_log.append(
            f"step1_drawer_or_cart_button({used_selector or 'aria'}) -> reached={ver.reached} ({ver.final_url})"
        )
        if ver.bot_challenge or ver.reached:
            return CheckoutNavigationOutcome(
                success=ver.reached,
                strategy="drawer_or_cart_button",
                selector=used_selector if (used_selector and not used_selector.startswith("role=")) else None,
                final_url=ver.final_url,
                bot_challenge=ver.bot_challenge,
                cache_failed=cache_failed,
                verification=ver,
                attempts_log=attempts_log,
                error=None if ver.reached else ver.reason,
            )
    else:
        attempts_log.append("step1_drawer_or_cart_button -> timeout_4s_no_clickable_trigger")

    direct_checkout_url = f"{store_origin}/checkout"
    record_hop(direct_checkout_url, None)
    try:
        last_nav_response = await page.goto(direct_checkout_url, wait_until="domcontentloaded")
    except PlaywrightError as exc:
        last_nav_response = None
        if is_hijack_detected():
            return _hijack_fail("direct_checkout_url", "step2_direct_checkout_url -> hijack_blocked")
        attempts_log.append(f"step2_direct_checkout_url -> nav_error:{exc}")

    await _settle()
    if is_hijack_detected():
        return _hijack_fail("direct_checkout_url", "step2_direct_checkout_url -> hijack_blocked")

    ver = await verify_checkout_dom_and_state(
        page, store_domain=store_domain, last_response=last_nav_response, cdp_tracker=cdp_tracker
    )
    attempts_log.append(
        f"step2_direct_checkout_url({direct_checkout_url}) -> reached={ver.reached} ({ver.final_url})"
    )
    return CheckoutNavigationOutcome(
        success=ver.reached,
        strategy="direct_checkout_url" if ver.reached else None,
        selector=None,
        final_url=ver.final_url,
        bot_challenge=ver.bot_challenge,
        hijack_detected=is_hijack_detected(),
        cache_failed=cache_failed,
        verification=ver,
        attempts_log=attempts_log,
        error=None if ver.reached else (ver.reason or "Unable to reach a verified Shopify Checkout page."),
    )


async def _replay_cached_checkout(
    page: Page,
    *,
    cached_recipe: CheckoutFlowRecipe,
    store_origin: str,
    store_domain: str,
    record_hop: Callable[[str, int | None], bool],
    is_hijack_detected: Callable[[], bool],
    cdp_tracker: CDPExceptionTracker | None,
    settle_coro: Callable[..., Any],
    attempts_log: list[str],
) -> CheckoutNavigationOutcome | None:
    """Replay a memorized checkout strategy; return `None` if replay fails and cascade must heal."""
    if cached_recipe.checkout_strategy == "direct_checkout_url":
        try:
            nav_resp = await page.goto(f"{store_origin}/checkout", wait_until="domcontentloaded")
        except PlaywrightError:
            nav_resp = None
        await settle_coro()
        if is_hijack_detected():
            return CheckoutNavigationOutcome(
                success=False,
                strategy="direct_checkout_url",
                final_url=page.url,
                hijack_detected=True,
                attempts_log=[*attempts_log, "step0_cache(direct_checkout_url) -> hijack_blocked"],
                error="Checkout Hijacking detected: external redirect blocked.",
            )
        ver = await verify_checkout_dom_and_state(
            page, store_domain=store_domain, last_response=nav_resp, cdp_tracker=cdp_tracker
        )
        attempts_log.append(f"step0_cache(direct_checkout_url) -> reached={ver.reached} ({page.url})")
        if ver.bot_challenge or ver.reached:
            return CheckoutNavigationOutcome(
                success=ver.reached,
                strategy="direct_checkout_url",
                final_url=ver.final_url,
                bot_challenge=ver.bot_challenge,
                verification=ver,
                attempts_log=attempts_log,
                error=None if ver.reached else ver.reason,
            )
        return None

    if cached_recipe.checkout_selector:
        try:
            loc = page.locator(cached_recipe.checkout_selector).first
            if await loc.count() > 0 and await loc.is_visible():
                href = await loc.get_attribute("href")
                if href:
                    record_hop(urljoin(page.url or store_origin, href), None)
                pre_cache_url = page.url
                clicked_ok, click_err = await click_cta_without_force(page, loc, timeout_ms=3_000)
                if not clicked_ok:
                    attempts_log.append(f"step0_cache({cached_recipe.checkout_selector}) -> {click_err}")
                    return None
                await settle_coro(pre_cache_url)
                if is_hijack_detected():
                    return CheckoutNavigationOutcome(
                        success=False,
                        strategy=cached_recipe.checkout_strategy,
                        selector=cached_recipe.checkout_selector,
                        final_url=page.url,
                        hijack_detected=True,
                        attempts_log=[*attempts_log, "step0_cache(selector) -> hijack_blocked"],
                        error="Checkout Hijacking detected: external redirect blocked.",
                    )
                ver = await verify_checkout_dom_and_state(
                    page, store_domain=store_domain, last_response=None, cdp_tracker=cdp_tracker
                )
                attempts_log.append(
                    f"step0_cache({cached_recipe.checkout_selector}) -> reached={ver.reached}"
                )
                if ver.bot_challenge or ver.reached:
                    return CheckoutNavigationOutcome(
                        success=ver.reached,
                        strategy=cached_recipe.checkout_strategy,
                        selector=cached_recipe.checkout_selector,
                        final_url=ver.final_url,
                        bot_challenge=ver.bot_challenge,
                        verification=ver,
                        attempts_log=attempts_log,
                        error=None if ver.reached else ver.reason,
                    )
        except PlaywrightError as exc:
            attempts_log.append(f"step0_cache({cached_recipe.checkout_selector}) -> error:{exc}")
    return None

"""2-stage self-healing Shopify Checkout navigation (`drawer/cart` within budget -> `/checkout`)."""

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


async def _has_visible_checkout_candidate(page: Page) -> bool:
    """Fast single-RPC DOM probe checking whether any checkout link/button is visible right now."""
    try:
        return bool(
            await page.evaluate(
                """(cssSelectors) => {
                    const roleRe = /(checkout|check out|commander|paiement|procéder)/i;
                    const isVis = (el) => {
                        if (!el) return false;
                        const r = el.getBoundingClientRect();
                        if (r.width <= 0 || r.height <= 0) return false;
                        const st = window.getComputedStyle(el);
                        return st.display !== 'none' && st.visibility !== 'hidden' && Number(st.opacity) > 0;
                    };
                    for (const sel of cssSelectors) {
                        if (Array.from(document.querySelectorAll(sel)).some(isVis)) return true;
                    }
                    for (const el of document.querySelectorAll('a, button, [role="link"], [role="button"]')) {
                        if (isVis(el) && roleRe.test(`${el.innerText || ''} ${el.getAttribute('aria-label') || ''}`)) {
                            return true;
                        }
                    }
                    return false;
                }""",
                list(CHECKOUT_CSS_SELECTORS),
            )
        )
    except PlaywrightError:
        return True


async def _try_click_checkout_trigger_within_budget(
    page: Page,
    *,
    store_origin: str,
    record_hop: Callable[[str, int | None], bool],
    budget_seconds: float = 2.4,
) -> tuple[bool, str | None, Response | None]:
    """Search up to `budget_seconds` for a visible Checkout trigger in drawer or `/cart`."""
    t_start = time.perf_counter()
    deadline = t_start + budget_seconds
    checked_cart_page = False

    while time.perf_counter() < deadline:
        if await _has_visible_checkout_candidate(page):
            for selector in CHECKOUT_CSS_SELECTORS:
                try:
                    matches = page.locator(selector)
                    for idx in range(min(await matches.count(), 4)):
                        loc = matches.nth(idx)
                        if not await loc.is_visible():
                            continue
                        href = await loc.get_attribute("href")
                        if href and not record_hop(urljoin(page.url or store_origin, href), None):
                            await click_cta_without_force(page, loc, timeout_ms=2_500)
                            return True, selector, None
                        clicked_ok, _ = await click_cta_without_force(page, loc, timeout_ms=3_000)
                        if clicked_ok:
                            return True, selector, None
                except PlaywrightError:
                    continue

            for role in ("link", "button"):
                try:
                    role_matches = page.get_by_role(role, name=CHECKOUT_ROLE_TEXT_RE)
                    for idx in range(min(await role_matches.count(), 4)):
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
                        clicked_ok, _ = await click_cta_without_force(page, loc, timeout_ms=3_000)
                        if clicked_ok:
                            return True, replay_sel, None
                except PlaywrightError:
                    continue

        now = time.perf_counter()
        remaining = deadline - now
        if (
            not checked_cart_page
            and (now - t_start) >= 0.65
            and remaining > 0.7
            and "/cart" not in urlparse(page.url).path.lower()
        ):
            checked_cart_page = True
            try:
                await page.goto(
                    f"{store_origin}/cart",
                    wait_until="domcontentloaded",
                    timeout=max(1_500, int(remaining * 1000)),
                )
                await page.wait_for_timeout(150)
                continue
            except PlaywrightError:
                break

        await page.wait_for_timeout(180)

    return False, None, None


def _build_hijack_outcome(
    strategy: str,
    final_url: str,
    attempts_log: list[str],
    *,
    selector: str | None = None,
    cache_failed: bool = False,
) -> CheckoutNavigationOutcome:
    return CheckoutNavigationOutcome(
        success=False,
        strategy=strategy,
        selector=selector,
        final_url=final_url,
        hijack_detected=True,
        cache_failed=cache_failed,
        attempts_log=attempts_log,
        error="Checkout Hijacking detected: external redirect blocked.",
    )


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
    """Execute the 2-stage self-healing Checkout navigation (`drawer/cart` -> `/checkout`)."""
    attempts_log: list[str] = []
    cache_failed = False
    last_nav_response: Response | None = None

    async def _settle(previous_url: str | None = None) -> None:
        if previous_url:
            nav_deadline = time.perf_counter() + 3.0
            cart_c_seen_at: float | None = None
            while time.perf_counter() < nav_deadline:
                if is_hijack_detected():
                    break
                cur = page.url
                if cur and cur != previous_url:
                    if "/cart/c/" not in cur.lower():
                        break
                    if cart_c_seen_at is None:
                        cart_c_seen_at = time.perf_counter()
                    try:
                        ready = bool(
                            await page.evaluate(
                                "() => !!document.querySelector('#CheckoutMain, #checkout-main, [data-shopify-checkout], form input[name*=\"email\" i], form input[name*=\"address\" i]')"
                            )
                        )
                        if ready:
                            break
                    except PlaywrightError:
                        pass
                    if time.perf_counter() - cart_c_seen_at >= 1.1:
                        break
                await page.wait_for_timeout(150)
        if settle_fn is not None:
            await settle_fn(page)
        else:
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=3_500)
            except PlaywrightError:
                pass
            await page.wait_for_timeout(300)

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

    pre_click_url = page.url
    clicked, used_selector, nav_resp = await _try_click_checkout_trigger_within_budget(
        page, store_origin=store_origin, record_hop=record_hop, budget_seconds=2.4
    )
    if clicked:
        await _settle(pre_click_url)
        if is_hijack_detected():
            attempts_log.append(f"step1_drawer_or_cart_button({used_selector}) -> hijack_blocked")
            return _build_hijack_outcome(
                "drawer_or_cart_button", page.url, attempts_log, selector=used_selector, cache_failed=cache_failed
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
        attempts_log.append("step1_drawer_or_cart_button -> timeout_no_clickable_trigger")

    direct_checkout_url = f"{store_origin}/checkout"
    record_hop(direct_checkout_url, None)
    try:
        last_nav_response = await page.goto(direct_checkout_url, wait_until="domcontentloaded")
    except PlaywrightError as exc:
        last_nav_response = None
        if is_hijack_detected():
            attempts_log.append("step2_direct_checkout_url -> hijack_blocked")
            return _build_hijack_outcome("direct_checkout_url", page.url, attempts_log, cache_failed=cache_failed)
        attempts_log.append(f"step2_direct_checkout_url -> nav_error:{exc}")

    await _settle()
    if is_hijack_detected():
        attempts_log.append("step2_direct_checkout_url -> hijack_blocked")
        return _build_hijack_outcome("direct_checkout_url", page.url, attempts_log, cache_failed=cache_failed)

    ver = await verify_checkout_dom_and_state(
        page, store_domain=store_domain, last_response=last_nav_response, cdp_tracker=cdp_tracker
    )
    attempts_log.append(f"step2_direct_checkout_url({direct_checkout_url}) -> reached={ver.reached} ({ver.final_url})")
    return CheckoutNavigationOutcome(
        success=ver.reached,
        strategy="direct_checkout_url" if ver.reached else None,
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
            return _build_hijack_outcome(
                "direct_checkout_url", page.url, [*attempts_log, "step0_cache(direct_checkout_url) -> hijack_blocked"]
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
                    return _build_hijack_outcome(
                        cached_recipe.checkout_strategy,
                        page.url,
                        [*attempts_log, "step0_cache(selector) -> hijack_blocked"],
                        selector=cached_recipe.checkout_selector,
                    )
                ver = await verify_checkout_dom_and_state(
                    page, store_domain=store_domain, last_response=None, cdp_tracker=cdp_tracker
                )
                attempts_log.append(f"step0_cache({cached_recipe.checkout_selector}) -> reached={ver.reached}")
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

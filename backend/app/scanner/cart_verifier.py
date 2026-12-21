"""Objective Shopify cart state verification (`/cart.js` + Headless Storefront GraphQL / DOM proofs)."""

from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass
from typing import Any, Self

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Response


@dataclass(slots=True)
class CartStateProof:
    """Objective result of checking cart contents via `/cart.js` or headless Storefront proofs."""

    has_items: bool
    item_count: int
    cart_js_supported: bool
    proof_source: str


class HeadlessCartMutationTracker:
    """Passive network observer detecting Shopify Storefront GraphQL / headless cart mutations."""

    def __init__(self, page: Page) -> None:
        self._page = page
        self.mutation_seen: bool = False
        self._handler = self._on_response

    def _on_response(self, response: Response) -> None:
        try:
            req = response.request
            if req.method.upper() != "POST" or not (200 <= response.status < 300):
                return
            url_l = response.url.lower()
            if any(
                token in url_l
                for token in ("/graphql", "/api/cart", "/cart/add", "storefront", "minibag")
            ):
                post_body = (req.post_data or "").lower()
                if not post_body or any(
                    k in post_body
                    for k in ("cartlinesadd", "cartcreate", "addtobag", "addtocart", "merchandiseid", "variant")
                ):
                    self.mutation_seen = True
        except PlaywrightError:
            return

    def __enter__(self) -> Self:
        self._page.on("response", self._handler)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        with contextlib.suppress(PlaywrightError, KeyError, ValueError):
            self._page.remove_listener("response", self._handler)


async def read_cart_badge_count(page: Page) -> int | None:
    """Read visible header cart/bag item count badge in DOM for delta comparison on headless SPAs."""
    try:
        val: int | None = await page.evaluate(
            """() => {
                const isVis = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    const st = window.getComputedStyle(el);
                    return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
                };
                const badgeSelectors = [
                    '[data-testid*="miniBagCount" i]',
                    '[data-testid*="cartCount" i]',
                    '[data-testid*="bagCount" i]',
                    '[data-cart-count]',
                    '.cart-count-bubble span[aria-hidden="true"]',
                    '.cart-count-bubble',
                ];
                for (const sel of badgeSelectors) {
                    const el = Array.from(document.querySelectorAll(sel)).find(isVis);
                    if (el) {
                        const raw = (el.getAttribute('data-cart-count') || el.innerText || '').trim();
                        if (/^\\d+$/.test(raw)) return Number(raw);
                    }
                }
                const ariaBtns = Array.from(document.querySelectorAll('a[aria-label], button[aria-label]')).filter(isVis);
                for (const el of ariaBtns) {
                    const aria = el.getAttribute('aria-label') || '';
                    const m = aria.match(/(\\d+)\\s+(?:articles?\\s+dans\\s+le\\s+panier|items?\\s+in\\s+(?:your\\s+)?(?:bag|cart|basket))/i);
                    if (m) return Number(m[1]);
                }
                return null;
            }"""
        )
        return int(val) if isinstance(val, (int, float)) else None
    except PlaywrightError:
        return None


async def verify_cart_state(
    page: Page,
    *,
    baseline_badge_count: int | None = None,
    saw_headless_cart_mutation: bool = False,
) -> CartStateProof:
    """Verify cart contents via `/cart.js` (authoritative when supported) or headless Storefront proofs."""
    try:
        cart_data: dict[str, Any] = await page.evaluate(
            """async () => {
                try {
                    const response = await fetch('/cart.js', {
                        credentials: 'same-origin',
                        headers: { 'Accept': 'application/json' },
                        cache: 'no-store',
                    });
                    if (!response.ok) {
                        return { supported: false, item_count: 0 };
                    }
                    const payload = await response.json();
                    if (payload && typeof payload.item_count === 'number') {
                        return { supported: true, item_count: payload.item_count };
                    }
                    return { supported: false, item_count: 0 };
                } catch (_) {
                    return { supported: false, item_count: 0 };
                }
            }"""
        )
    except PlaywrightError:
        cart_data = {"supported": False, "item_count": 0}

    if cart_data.get("supported") is True:
        count = int(cart_data.get("item_count") or 0)
        return CartStateProof(
            has_items=count > 0,
            item_count=count,
            cart_js_supported=True,
            proof_source="/cart.js",
        )

    try:
        headless_proof: dict[str, Any] = await page.evaluate(
            """() => {
                const isVisible = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    const st = window.getComputedStyle(el);
                    return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden' && Number(st.opacity) > 0;
                };

                const cartPermalink = Array.from(
                    document.querySelectorAll(
                        'a[href*="/cart/c/"], a[href*="/checkouts/"], ' +
                        '[data-testid*="miniBag-checkout" i], [data-testid*="cart-checkout" i]'
                    )
                ).find(isVisible);
                if (cartPermalink) {
                    return { has_items: true, count: 1, source: 'headless_checkout_permalink' };
                }

                const drawerItem = Array.from(
                    document.querySelectorAll(
                        '[data-testid*="miniBag-miniBagItem-" i], [data-testid*="miniBagItem" i], ' +
                        '[role="dialog"] [data-testid*="cart-item" i]'
                    )
                ).find(isVisible);
                if (drawerItem) {
                    return { has_items: true, count: 1, source: 'headless_minibag_item' };
                }

                if (/\\/cart(\\/|$|\\?)/i.test(window.location.pathname)) {
                    const checkoutTrigger = Array.from(
                        document.querySelectorAll('a[href*="/checkout"], button[name="checkout"], [data-checkout-button]')
                    ).find(isVisible);
                    if (checkoutTrigger) {
                        return { has_items: true, count: 1, source: 'cart_page_checkout_trigger' };
                    }
                }
                return { has_items: false, count: 0, source: 'none' };
            }"""
        )
        if headless_proof.get("has_items") is True:
            return CartStateProof(
                has_items=True,
                item_count=int(headless_proof.get("count") or 1),
                cart_js_supported=False,
                proof_source=str(headless_proof.get("source") or "headless_dom"),
            )
    except PlaywrightError:
        pass

    current_badge = await read_cart_badge_count(page)
    if current_badge is not None and current_badge > 0:
        badge_incremented = baseline_badge_count is not None and current_badge > baseline_badge_count
        if badge_incremented or saw_headless_cart_mutation:
            return CartStateProof(
                has_items=True,
                item_count=current_badge,
                cart_js_supported=False,
                proof_source="headless_cart_badge_delta",
            )

    return CartStateProof(
        has_items=False,
        item_count=0,
        cart_js_supported=False,
        proof_source="none",
    )


async def poll_cart_state_after_click(
    page: Page,
    *,
    baseline_badge_count: int | None,
    tracker: HeadlessCartMutationTracker,
    initial_wait_ms: int = 320,
    headless_budget_seconds: float = 2.1,
) -> CartStateProof:
    """Wait for cart update: fast initial check with bounded poll for AJAX Liquid & headless SPAs."""
    t_start = time.perf_counter()
    await page.wait_for_timeout(initial_wait_ms)
    proof = await verify_cart_state(
        page,
        baseline_badge_count=baseline_badge_count,
        saw_headless_cart_mutation=tracker.mutation_seen,
    )
    if proof.has_items:
        return proof

    budget = 0.85 if proof.cart_js_supported else headless_budget_seconds
    deadline = t_start + budget
    while time.perf_counter() < deadline:
        await page.wait_for_timeout(240)
        proof = await verify_cart_state(
            page,
            baseline_badge_count=baseline_badge_count,
            saw_headless_cart_mutation=tracker.mutation_seen,
        )
        if proof.has_items:
            return proof
    return proof

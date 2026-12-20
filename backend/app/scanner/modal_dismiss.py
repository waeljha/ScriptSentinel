"""Resilient non-blocking cookie, CMP, and newsletter modal dismissal for Shopify themes."""

from __future__ import annotations

import re

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page

KNOWN_MODAL_DISMISS_SELECTORS: tuple[str, ...] = (
    "#onetrust-accept-btn-handler",
    "#didomi-notice-agree-button",
    "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
    ".shopify-pc__banner__btn-accept",
    "#shopify-pc__banner__btn-accept",
    ".needsclick.klaviyo-close-form",
    "button.klaviyo-close-form",
    "[data-privy-close]",
    "[data-testid='close-button']",
    "[aria-label='Close dialog' i]",
    "[aria-label='Close modal' i]",
    "[aria-label='Close popup' i]",
)

MODAL_DISMISS_TEXT_RE = re.compile(
    r"(accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss)",
    re.IGNORECASE,
)

PURCHASE_OR_CART_GUARD_RE = re.compile(
    r"(add to (cart|bag|basket)|ajouter au panier|checkout|check out|commander|paiement|"
    r"procéder|buy now|acheter|panier|minibag|cart[-_]?drawer|side[-_]?cart)",
    re.IGNORECASE,
)

_NAV_OR_CART_ANCESTOR_SELECTOR = (
    'header, nav, [role="navigation"], '
    '[id*="navigation" i], [class*="navigation" i], [data-testid*="navigation" i], '
    '[class*="header_" i], [class*="site-header" i], [data-testid*="header" i], '
    '[class*="mobile-menu" i], [id*="mobile-menu" i], [data-testid*="menu" i], '
    '[data-testid*="search" i], '
    'form[action*="/cart"], [id*="cart" i], [class*="cart-drawer" i], '
    '[class*="minicart" i], [data-testid*="miniBag" i], [data-testid*="cart" i]'
)


async def _is_safe_clickable_overlay_control(page: Page, selector: str) -> bool:
    """Verify a Pass-1 deterministic selector is on-screen, hit-testable, and not a nav/cart toggle."""
    try:
        return bool(
            await page.evaluate(
                """({ sel, forbiddenAncestors }) => {
                    const el = document.querySelector(sel);
                    if (!el) return false;
                    if (el.closest(forbiddenAncestors)) return false;
                    let cur = el;
                    while (cur && cur !== document.documentElement) {
                        if (cur.getAttribute('aria-hidden') === 'true' || cur.hasAttribute('hidden') || cur.hasAttribute('inert')) {
                            return false;
                        }
                        const st = window.getComputedStyle(cur);
                        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) {
                            return false;
                        }
                        cur = cur.parentElement;
                    }
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) return false;
                    if (r.bottom <= 0 || r.top >= window.innerHeight || r.right <= 0 || r.left >= window.innerWidth) {
                        return false;
                    }
                    const cx = Math.min(Math.max(r.left + r.width / 2, 1), window.innerWidth - 1);
                    const cy = Math.min(Math.max(r.top + r.height / 2, 1), window.innerHeight - 1);
                    const hit = document.elementFromPoint(cx, cy);
                    return !!hit && (el === hit || el.contains(hit));
                }""",
                {"sel": selector, "forbiddenAncestors": _NAV_OR_CART_ANCESTOR_SELECTOR},
            )
        )
    except PlaywrightError:
        return False


async def dismiss_modals(page: Page, *, send_escape: bool = True) -> list[str]:
    """Non-blocking cleanup of cookie banners, geo popups, and marketing modals.

    - Presses `Escape` (when `send_escape=True`).
    - Clicks deterministic CMP/Klaviyo/Privy close buttons and semantic ARIA dialog controls
      while strictly ignoring purchase, add-to-cart, checkout, cart-drawer, and mobile header/navigation
      toggle controls, and requiring real viewport hit-test visibility (`elementFromPoint`).
    """
    dismissed: list[str] = []

    if send_escape:
        try:
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(120)
        except PlaywrightError:
            pass

    # Pass 1: Fast deterministic selectors for common CMPs & Shopify popups
    for selector in KNOWN_MODAL_DISMISS_SELECTORS:
        try:
            loc = page.locator(selector).first
            if (
                await loc.count() > 0
                and await loc.is_visible()
                and await _is_safe_clickable_overlay_control(page, selector)
            ):
                await loc.click(timeout=1_000)
                dismissed.append(selector)
                await page.wait_for_timeout(120)
        except PlaywrightError:
            continue

    # Pass 2: Semantic ARIA / visible button text matching with strict nav/cart & hit-test guard
    try:
        clicked_labels: list[str] = await page.evaluate(
            """(forbiddenAncestors) => {
                const allowRe = /(accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss)/i;
                const blockRe = /(add to (cart|bag|basket)|ajouter au panier|checkout|check out|commander|paiement|procéder|buy now|acheter|panier|minibag|cart[-_]?drawer|side[-_]?cart|wishlist|liste de souhaits|size|taille|navigation|menu|search|recherche|filter|filtre)/i;
                const overlaySelector = (
                    '[role="dialog"], [aria-modal="true"], [id*="cookie" i], [class*="cookie" i], ' +
                    '[id*="consent" i], [class*="consent" i], [id*="onetrust" i], [id*="modal" i], ' +
                    '[class*="modal" i], [id*="popup" i], [class*="popup" i], [class*="banner" i], ' +
                    '[id*="klaviyo" i], [class*="klaviyo" i]'
                );
                const clicked = [];

                const hasHiddenAncestor = (node) => {
                    let cur = node;
                    while (cur && cur !== document.documentElement) {
                        if (
                            cur.getAttribute('aria-hidden') === 'true' ||
                            cur.hasAttribute('hidden') ||
                            cur.hasAttribute('inert')
                        ) {
                            return true;
                        }
                        const st = window.getComputedStyle(cur);
                        if (
                            st.display === 'none' ||
                            st.visibility === 'hidden' ||
                            Number(st.opacity) === 0 ||
                            st.pointerEvents === 'none'
                        ) {
                            return true;
                        }
                        cur = cur.parentElement;
                    }
                    return false;
                };

                const candidates = Array.from(
                    document.querySelectorAll('button, [role="button"], input[type="button"]')
                );

                for (const el of candidates) {
                    const rect = el.getBoundingClientRect();
                    if (rect.width <= 0 || rect.height <= 0) continue;
                    if (
                        rect.bottom <= 0 ||
                        rect.top >= window.innerHeight ||
                        rect.right <= 0 ||
                        rect.left >= window.innerWidth
                    ) {
                        continue;
                    }
                    if (hasHiddenAncestor(el)) continue;

                    const text = (el.innerText || el.value || '').trim();
                    const aria = (el.getAttribute('aria-label') || '').trim();
                    const title = (el.getAttribute('title') || '').trim();
                    const testid = (el.getAttribute('data-testid') || '').trim();
                    const combined = `${text} ${aria} ${title}`.trim();

                    if (!combined || combined.length > 90) continue;
                    if (!allowRe.test(combined)) continue;
                    if (blockRe.test(`${combined} ${testid} ${el.id || ''} ${el.className || ''}`)) continue;
                    if (el.closest(forbiddenAncestors)) continue;

                    const overlayRoot = el.closest(overlaySelector);
                    if (!overlayRoot && !/(tout accepter|accept all|allow all|autoriser tous|no thanks|non merci)/i.test(combined)) {
                        continue;
                    }
                    if (overlayRoot && overlayRoot.closest(forbiddenAncestors)) {
                        continue;
                    }

                    const cx = Math.min(Math.max(rect.left + rect.width / 2, 1), window.innerWidth - 1);
                    const cy = Math.min(Math.max(rect.top + rect.height / 2, 1), window.innerHeight - 1);
                    const topEl = document.elementFromPoint(cx, cy);
                    if (!topEl || (el !== topEl && !el.contains(topEl))) {
                        continue;
                    }

                    try {
                        el.click();
                        clicked.push(combined.slice(0, 50));
                    } catch (_) {}
                }
                return clicked;
            }""",
            _NAV_OR_CART_ANCESTOR_SELECTOR,
        )
        if clicked_labels:
            dismissed.extend(clicked_labels)
            await page.wait_for_timeout(150)
    except PlaywrightError:
        pass

    return dismissed

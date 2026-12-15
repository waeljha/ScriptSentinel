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


async def dismiss_modals(page: Page, *, send_escape: bool = True) -> list[str]:
    """Non-blocking cleanup of cookie banners, geo popups, and marketing modals.

    - Presses `Escape` (when `send_escape=True`).
    - Clicks deterministic CMP/Klaviyo/Privy close buttons and semantic ARIA dialog controls
      while strictly ignoring purchase, add-to-cart, checkout, and cart-drawer controls.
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
            if await loc.count() > 0 and await loc.is_visible():
                await loc.click(timeout=1_000)
                dismissed.append(selector)
                await page.wait_for_timeout(120)
        except PlaywrightError:
            continue

    # Pass 2: Semantic ARIA / visible button text matching with strict anti-purchase/cart-drawer guard
    try:
        clicked_labels: list[str] = await page.evaluate(
            """() => {
                const allowRe = /(accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss)/i;
                const blockRe = /(add to (cart|bag|basket)|ajouter au panier|checkout|check out|commander|paiement|procéder|buy now|acheter|panier|minibag|cart[-_]?drawer|side[-_]?cart|wishlist|liste de souhaits|size|taille)/i;
                const clicked = [];

                const candidates = Array.from(
                    document.querySelectorAll('button, [role="button"], input[type="button"]')
                );

                for (const el of candidates) {
                    const rect = el.getBoundingClientRect();
                    if (rect.width <= 0 || rect.height <= 0) continue;
                    const style = window.getComputedStyle(el);
                    if (style.visibility === 'hidden' || style.display === 'none') continue;

                    const text = (el.innerText || el.value || '').trim();
                    const aria = (el.getAttribute('aria-label') || '').trim();
                    const title = (el.getAttribute('title') || '').trim();
                    const testid = (el.getAttribute('data-testid') || '').trim();
                    const combined = `${text} ${aria} ${title}`.trim();

                    if (!combined || combined.length > 90) continue;
                    if (!allowRe.test(combined)) continue;
                    if (blockRe.test(`${combined} ${testid} ${el.id || ''} ${el.className || ''}`)) continue;

                    if (el.closest('form[action*="/cart"], [id*="cart" i], [class*="cart-drawer" i], [class*="minicart" i], [data-testid*="miniBag" i], [data-testid*="cart" i]')) {
                        continue;
                    }

                    const inOverlay = !!el.closest(
                        '[role="dialog"], [aria-modal="true"], [id*="cookie" i], [class*="cookie" i], ' +
                        '[id*="consent" i], [class*="consent" i], [id*="onetrust" i], [id*="modal" i], ' +
                        '[class*="modal" i], [id*="popup" i], [class*="popup" i], [class*="banner" i], ' +
                        '[id*="klaviyo" i], [class*="klaviyo" i]'
                    );
                    if (!inOverlay && !/(tout accepter|accept all|allow all|autoriser tous|no thanks|non merci)/i.test(combined)) {
                        continue;
                    }

                    try {
                        el.click();
                        clicked.push(combined.slice(0, 50));
                    } catch (_) {}
                }
                return clicked;
            }"""
        )
        if clicked_labels:
            dismissed.extend(clicked_labels)
            await page.wait_for_timeout(150)
    except PlaywrightError:
        pass

    return dismissed

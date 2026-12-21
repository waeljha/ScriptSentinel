"""Resilient non-blocking cookie, CMP, geolocation, and newsletter modal dismissal for Shopify."""

from __future__ import annotations

import re

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Locator, Page

GEOLOCATION_OVERLAY_SELECTOR = (
    '[data-testid*="storeSelector" i], [id*="storeSelector" i], [class*="storeSelector" i], '
    '[data-testid*="store-selector" i], [id*="store-selector" i], [class*="store-selector" i], '
    '[data-testid*="geolocation" i], [id*="geolocation" i], [class*="geolocation" i], '
    '[data-testid*="region-selector" i], [id*="region-selector" i], [class*="region-selector" i], '
    '[class*="region_selector" i], '
    '[data-testid*="country-selector" i], [id*="country-selector" i], [class*="country-selector" i], '
    '[class*="country_selector" i], '
    '[data-testid*="locale-selector" i], [id*="locale-selector" i], [class*="locale-selector" i], '
    '[class*="locale_selector" i], '
    '[data-testid*="location-selector" i], [class*="location-selector" i], '
    '[data-testid*="market-selector" i], [class*="market-selector" i], '
    '.shopify-section-geolocation, [id*="glbe-" i], [class*="glbe-" i]'
)

GEOLOCATION_BLOCKER_RE = re.compile(
    r"(geolocation|region[-_]?selector|store[-_]?selector|storeselector|"
    r"country[-_]?selector|locale[-_]?selector|location[-_]?selector|market[-_]?selector|glbe[-_])",
    re.IGNORECASE,
)

KNOWN_MODAL_DISMISS_SELECTORS: tuple[str, ...] = (
    "#onetrust-accept-btn-handler",
    "#didomi-notice-agree-button",
    "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll",
    ".shopify-pc__banner__btn-accept",
    "#shopify-pc__banner__btn-accept",
    ".needsclick.klaviyo-close-form",
    "button.klaviyo-close-form",
    "[data-privy-close]",
    "[data-geolocation-close]",
    ".locale-selectors__close",
    "#glbe-close",
    ".glbe-close",
    "[data-testid*='storeSelector' i] [data-testid*='close' i]",
    "[data-testid*='storeSelector' i] button[aria-label*='close' i]",
    "[data-testid*='storeSelector' i] button[aria-label*='fermer' i]",
    "[data-testid*='geolocation' i] [data-testid*='close' i]",
    "[data-testid*='geolocation' i] button[aria-label*='close' i]",
    "[class*='geolocation' i] button[aria-label*='close' i]",
    "[class*='region-selector' i] button[aria-label*='close' i]",
    "[class*='country-selector' i] button[aria-label*='close' i]",
    "[class*='locale-selector' i] button[aria-label*='close' i]",
    "[data-testid='close-button']",
    "[aria-label='Close dialog' i]",
    "[aria-label='Close modal' i]",
    "[aria-label='Close popup' i]",
)

MODAL_DISMISS_TEXT_RE = re.compile(
    r"(accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss|"
    r"stay on|stay in|stay here|rester sur|continue|continuer|keep shopping)",
    re.IGNORECASE,
)

PURCHASE_OR_CART_GUARD_RE = re.compile(
    r"(add to (cart|bag|basket)|ajouter au panier|checkout|check out|commander|paiement|"
    r"procéder|buy now|acheter|panier|minibag|cart[-_]?drawer|side[-_]?cart)",
    re.IGNORECASE,
)

_STRICT_NAV_OR_CART_SELECTOR = (
    'nav, [role="navigation"], '
    '[id*="navigation" i], [class*="navigation" i], [data-testid*="navigation" i], '
    '[class*="mobile-menu" i], [id*="mobile-menu" i], [data-testid*="menu" i], '
    '[data-testid*="search" i], '
    'form[action*="/cart"], [id*="cart" i], [class*="cart-drawer" i], '
    '[class*="minicart" i], [data-testid*="miniBag" i], [data-testid*="cart" i]'
)

_HEADER_ANCESTOR_SELECTOR = (
    'header, [class*="header_" i], [class*="site-header" i], [data-testid*="header" i]'
)


def is_geolocation_blocker(blocker_summary: str | None) -> bool:
    """Return True if an `elementFromPoint` blocker descriptor identifies a geolocation/locale overlay."""
    return bool(blocker_summary and GEOLOCATION_BLOCKER_RE.search(blocker_summary))


async def dismiss_modals(page: Page, *, send_escape: bool = True) -> list[str]:
    """Non-blocking cleanup of cookie banners, geolocation/store selectors, and marketing modals."""
    dismissed: list[str] = []
    args = {
        "selectors": list(KNOWN_MODAL_DISMISS_SELECTORS),
        "strictForbidden": _STRICT_NAV_OR_CART_SELECTOR,
        "headerAncestors": _HEADER_ANCESTOR_SELECTOR,
        "geoOverlaySel": GEOLOCATION_OVERLAY_SELECTOR,
    }

    try:
        probe = await page.evaluate(
            """({ selectors, strictForbidden, headerAncestors, geoOverlaySel }) => {
                const overlaySel = (
                    '[role="dialog"], [aria-modal="true"], [id*="cookie" i], [class*="cookie" i], ' +
                    '[id*="consent" i], [class*="consent" i], [id*="onetrust" i], [id*="modal" i], ' +
                    '[class*="modal" i], [id*="popup" i], [class*="popup" i], [class*="banner" i], ' +
                    '[id*="klaviyo" i], [class*="klaviyo" i], ' + geoOverlaySel
                );
                const isVis = (node) => {
                    if (!node) return false;
                    for (let c = node; c && c !== document.documentElement; c = c.parentElement) {
                        if (c.getAttribute('aria-hidden') === 'true' || c.hasAttribute('hidden') || c.hasAttribute('inert')) return false;
                        const st = window.getComputedStyle(c);
                        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return false;
                    }
                    const r = node.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < window.innerHeight && r.right > 0 && r.left < window.innerWidth;
                };
                const hasOverlay = Array.from(document.querySelectorAll(overlaySel)).some(
                    (el) => !el.closest(strictForbidden) && isVis(el)
                );
                const safeSelectors = [];
                for (const sel of selectors) {
                    const el = document.querySelector(sel);
                    if (!el || el.closest(strictForbidden)) continue;
                    if (el.closest(headerAncestors) && !el.closest(geoOverlaySel)) continue;
                    if (!isVis(el)) continue;
                    const r = el.getBoundingClientRect();
                    const cx = Math.min(Math.max(r.left + r.width / 2, 1), window.innerWidth - 1);
                    const cy = Math.min(Math.max(r.top + r.height / 2, 1), window.innerHeight - 1);
                    const hit = document.elementFromPoint(cx, cy);
                    if (hit && (el === hit || el.contains(hit))) safeSelectors.push(sel);
                }
                return { hasOverlay, safeSelectors };
            }""",
            args,
        )
    except PlaywrightError:
        probe = {"hasOverlay": False, "safeSelectors": []}

    if send_escape and bool(probe.get("hasOverlay")):
        try:
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(70)
        except PlaywrightError:
            pass

    for selector in probe.get("safeSelectors", []):
        try:
            loc = page.locator(selector).first
            if await loc.count() > 0 and await loc.is_visible():
                await loc.click(timeout=900)
                dismissed.append(selector)
                await page.wait_for_timeout(80)
        except PlaywrightError:
            continue

    try:
        clicked_labels: list[str] = await page.evaluate(
            """({ strictForbidden, headerAncestors, geoOverlaySel }) => {
                const closeOrStayRe = /(accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss|got it|stay on|stay in|stay here|rester sur|rester dans|keep shopping|continuer mes achats)/i;
                const geoContinueRe = /^(continue|continuer|continue to store|continue shopping|confirm|confirmer|save|ok)$/i;
                const closeAttrRe = /(close|fermer|dismiss)/i;
                const symbolCrossRe = /^[×✕✖xX]$/;
                const blockRe = /(add to (cart|bag|basket)|ajouter au panier|checkout|check out|commander|paiement|procéder|buy now|acheter|panier|minibag|cart[-_]?drawer|side[-_]?cart|wishlist|liste de souhaits|size|taille|navigation|menu|search|recherche|filter|filtre)/i;
                const overlaySelector = (
                    '[role="dialog"], [aria-modal="true"], [id*="cookie" i], [class*="cookie" i], ' +
                    '[id*="consent" i], [class*="consent" i], [id*="onetrust" i], [id*="modal" i], ' +
                    '[class*="modal" i], [id*="popup" i], [class*="popup" i], [class*="banner" i], ' +
                    '[id*="klaviyo" i], [class*="klaviyo" i], ' + geoOverlaySel
                );
                const clicked = [];
                const isHittable = (el) => {
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0 || r.bottom <= 0 || r.top >= window.innerHeight || r.right <= 0 || r.left >= window.innerWidth) return false;
                    for (let c = el; c && c !== document.documentElement; c = c.parentElement) {
                        if (c.getAttribute('aria-hidden') === 'true' || c.hasAttribute('hidden') || c.hasAttribute('inert')) return false;
                        const st = window.getComputedStyle(c);
                        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0 || st.pointerEvents === 'none') return false;
                    }
                    const cx = Math.min(Math.max(r.left + r.width / 2, 1), window.innerWidth - 1);
                    const cy = Math.min(Math.max(r.top + r.height / 2, 1), window.innerHeight - 1);
                    const topEl = document.elementFromPoint(cx, cy);
                    return !!topEl && (el === topEl || el.contains(topEl));
                };

                const candidates = Array.from(
                    document.querySelectorAll('button, [role="button"], a[role="button"], input[type="button"], input[type="submit"]')
                );
                for (const el of candidates) {
                    if (el.closest(strictForbidden)) continue;
                    const geoRoot = el.closest(geoOverlaySel);
                    if (el.closest(headerAncestors) && !geoRoot) continue;
                    if (!isHittable(el)) continue;

                    const text = (el.innerText || el.value || '').trim();
                    const aria = (el.getAttribute('aria-label') || '').trim();
                    const title = (el.getAttribute('title') || '').trim();
                    const testid = (el.getAttribute('data-testid') || '').trim();
                    const cls = typeof el.className === 'string' ? el.className : '';
                    const combined = `${text} ${aria} ${title}`.trim();
                    if (combined.length > 90 || blockRe.test(`${combined} ${testid} ${el.id || ''} ${cls}`)) continue;

                    const overlayRoot = geoRoot || el.closest(overlaySelector);
                    if (overlayRoot && overlayRoot.closest(strictForbidden)) continue;

                    const rect = el.getBoundingClientRect();
                    const isDropdown = el.hasAttribute('aria-haspopup') || el.getAttribute('role') === 'combobox' || el.hasAttribute('aria-expanded');
                    const isCloseIcon = (
                        overlayRoot && !isDropdown && (
                            symbolCrossRe.test(text) ||
                            (closeAttrRe.test(`${aria} ${title} ${testid} ${el.id || ''} ${cls}`) && text.length <= 16) ||
                            (geoRoot && !!el.querySelector('svg') && text === '' && rect.width <= 60 && rect.height <= 60)
                        )
                    );
                    const matchesText = combined.length > 0 && closeOrStayRe.test(combined);
                    if (!matchesText && !isCloseIcon) continue;
                    if (!overlayRoot && !/(tout accepter|accept all|allow all|autoriser tous|no thanks|non merci)/i.test(combined)) continue;

                    try {
                        el.click();
                        clicked.push((combined || testid || 'overlay-close-icon').slice(0, 50));
                    } catch (_) {}
                }

                // Tier B: Geolocation "Continue" / "Stay" / "Confirm" fallback if selector remains visible
                const remainingGeo = Array.from(document.querySelectorAll(geoOverlaySel)).filter((g) => {
                    if (g.closest(strictForbidden)) return false;
                    const r = g.getBoundingClientRect();
                    const st = window.getComputedStyle(g);
                    return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
                });
                for (const geoRoot of remainingGeo) {
                    const btns = Array.from(geoRoot.querySelectorAll('button, [role="button"], a[role="button"], input[type="submit"]'));
                    for (const btn of btns) {
                        if (!isHittable(btn)) continue;
                        const txt = (btn.innerText || btn.value || '').trim();
                        const aria = (btn.getAttribute('aria-label') || '').trim();
                        const testid = (btn.getAttribute('data-testid') || '').trim();
                        const cls = typeof btn.className === 'string' ? btn.className : '';
                        if (blockRe.test(`${txt} ${aria} ${testid} ${cls}`)) continue;
                        if (geoContinueRe.test(txt) || geoContinueRe.test(aria) || /(stay|continue|continuer|rester|confirm)/i.test(`${txt} ${aria}`)) {
                            try {
                                btn.click();
                                clicked.push(`geo:${(txt || aria || testid).slice(0, 40)}`);
                                break;
                            } catch (_) {}
                        }
                    }
                }
                return clicked;
            }""",
            args,
        )
        if clicked_labels:
            dismissed.extend(clicked_labels)
            await page.wait_for_timeout(90)
    except PlaywrightError:
        pass

    return dismissed


async def isolate_persistent_geolocation_overlay(
    page: Page,
    *,
    cta_locator: Locator | None = None,
) -> str | None:
    """Isolate a persistent geolocation/region/store selector that stayed blocking after UI close attempts."""
    try:
        cta_handle = await cta_locator.element_handle(timeout=800) if cta_locator is not None else None
    except PlaywrightError:
        cta_handle = None

    try:
        isolated: str | None = await page.evaluate(
            """({ geoOverlaySel, strictForbidden, ctaEl }) => {
                const describe = (node) => {
                    const st = window.getComputedStyle(node);
                    const idPart = node.id ? `#${node.id}` : '';
                    const clsPart = typeof node.className === 'string' && node.className.trim()
                        ? `.${node.className.trim().split(/\\s+/).slice(0, 2).join('.')}`
                        : '';
                    const tid = node.getAttribute('data-testid');
                    return `${node.tagName.toLowerCase()}${idPart}${clsPart}${tid ? `[data-testid="${tid}"]` : ''}(pos=${st.position},z=${st.zIndex})`;
                };
                const mainEl = document.querySelector('main, form[action*="/cart/add"]');
                const labels = [];
                for (const geo of document.querySelectorAll(geoOverlaySel)) {
                    if (geo === document.body || geo === document.documentElement || geo.closest(strictForbidden)) continue;
                    if ((ctaEl && geo.contains(ctaEl)) || (mainEl && geo.contains(mainEl))) continue;
                    const r = geo.getBoundingClientRect();
                    const st = window.getComputedStyle(geo);
                    if (r.width <= 0 || r.height <= 0 || st.display === 'none' || st.visibility === 'hidden') continue;
                    labels.push(describe(geo));
                    geo.setAttribute('data-ss-geolocation-isolated', 'true');
                    geo.style.setProperty('display', 'none', 'important');
                    geo.style.setProperty('visibility', 'hidden', 'important');
                    geo.style.setProperty('pointer-events', 'none', 'important');
                    const p = geo.parentElement;
                    if (p && p !== document.body && p !== document.documentElement &&
                        !(ctaEl && p.contains(ctaEl)) && !(mainEl && p.contains(mainEl)) &&
                        window.getComputedStyle(p).position === 'fixed') {
                        p.setAttribute('data-ss-geolocation-isolated', 'true');
                        p.style.setProperty('display', 'none', 'important');
                        p.style.setProperty('pointer-events', 'none', 'important');
                    }
                }
                return labels.length > 0 ? labels.join(', ') : null;
            }""",
            {
                "geoOverlaySel": GEOLOCATION_OVERLAY_SELECTOR,
                "strictForbidden": _STRICT_NAV_OR_CART_SELECTOR,
                "ctaEl": cta_handle,
            },
        )
        if isolated:
            await page.wait_for_timeout(50)
        return isolated
    except PlaywrightError:
        return None

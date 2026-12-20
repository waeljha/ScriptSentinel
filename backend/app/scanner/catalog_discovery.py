"""DOM catalog fallback and PDP available-variant resolution for Shopify & headless storefronts."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page

from app.scanner.models import CheckoutFlowRecipe
from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard

_SECONDARY_VARIANT_CONTAINERS = (
    'aside, header, nav, footer, '
    '[data-testid*="getTheLook" i], [data-testid*="sizeGuide" i], [data-testid*="productRecs" i], '
    '[class*="cart-drawer" i], [data-testid*="miniBag" i]'
)


async def select_available_variant_option_if_needed(
    page: Page,
    *,
    only_if_unselected: bool = False,
) -> str | None:
    """Select an available primary PDP size/variant pill when none is active."""
    size_selectors = (
        "[data-testid^='pdp-size-'][data-testid$='-select']:not([disabled]):not([aria-disabled='true'])",
        "fieldset [role='radio']:not([aria-disabled='true']):not([disabled])",
        ".product-form__input input[type='radio']:not([disabled]) + label",
        "[data-option-value]:not([disabled]):not(.sold-out):not(.disabled)",
    )
    for sel in size_selectors:
        try:
            target_idx: int | None = await page.evaluate(
                """({ sel, excludedAncestors, onlyIfUnselected }) => {
                    const all = Array.from(document.querySelectorAll(sel));
                    const primary = [];
                    for (let i = 0; i < all.length; i++) {
                        const el = all[i];
                        if (el.closest(excludedAncestors)) continue;
                        const r = el.getBoundingClientRect();
                        const st = window.getComputedStyle(el);
                        if (r.width <= 0 || r.height <= 0 || st.display === 'none' || st.visibility === 'hidden') continue;
                        primary.push({ el, idx: i });
                    }
                    if (primary.length === 0) return null;
                    if (onlyIfUnselected) {
                        const alreadySelected = primary.some(({ el }) => {
                            const cls = String(el.className || '');
                            if (el.getAttribute('aria-checked') === 'true' || el.getAttribute('aria-pressed') === 'true') return true;
                            if (/(^|[-_\\s])(selected|active|is-active|is-selected|checked)([-_\\s]|$)/i.test(cls)) return true;
                            const forId = el.getAttribute('for');
                            const linkedInput = forId ? document.getElementById(forId) : el.querySelector('input[type="radio"]');
                            return !!(linkedInput && linkedInput.checked);
                        });
                        if (alreadySelected) return null;
                    }
                    for (const { el, idx } of primary) {
                        const cls = String(el.className || '').toLowerCase();
                        if (!/out-of-stock|sold-out|unavailable|stock-alert|disabled/.test(cls)) return idx;
                    }
                    return null;
                }""",
                {
                    "sel": sel,
                    "excludedAncestors": _SECONDARY_VARIANT_CONTAINERS,
                    "onlyIfUnselected": only_if_unselected,
                },
            )
            if target_idx is None:
                continue
            candidate = page.locator(sel).nth(int(target_idx))
            await candidate.scroll_into_view_if_needed(timeout=1_500)
            await candidate.click(timeout=2_000)
            await page.wait_for_timeout(350)
            return sel
        except PlaywrightError:
            continue
    return None


def extract_handle_and_variant_from_url(product_url: str | None) -> tuple[str | None, int | None]:
    """Parse `(product_handle, variant_id)` from a Shopify `/products/{handle}?variant={id}` URL."""
    if not product_url:
        return None, None
    parsed = urlparse(product_url)
    handle: str | None = None
    parts = [seg for seg in parsed.path.split("/") if seg]
    for idx, seg in enumerate(parts):
        if seg.lower() == "products" and idx + 1 < len(parts):
            candidate = parts[idx + 1].strip()
            if candidate and not candidate.endswith(".json"):
                handle = candidate
                break

    variant_id: int | None = None
    query = parse_qs(parsed.query)
    raw_variants = query.get("variant") or []
    if raw_variants and str(raw_variants[0]).strip().isdigit():
        variant_id = int(str(raw_variants[0]).strip())
    return handle, variant_id


async def discover_product_from_catalog_dom(
    page: Page,
    store_origin: str,
    *,
    ssrf_guard: SSRFGuard,
    cached_recipe: CheckoutFlowRecipe | None = None,
) -> tuple[str | None, str | None, int | None]:
    """Fallback catalog scraper when `/products.json` is disabled by the merchant.

    Walks up to 8 candidate product pages and returns the first one exposing an in-stock
    variant (sold-out PDPs are skipped). Returns `(product_url, product_handle, variant_id)`.
    """
    candidates = await list_catalog_dom_candidates(
        page, store_origin, ssrf_guard=ssrf_guard, cached_recipe=cached_recipe
    )
    first_url: str | None = None
    for cand_url in candidates[:8]:
        first_url = first_url or cand_url
        try:
            await page.goto(cand_url, wait_until="domcontentloaded")
            await page.wait_for_timeout(1_500)
        except PlaywrightError:
            continue
        handle, variant_id = await resolve_available_variant_on_product_page(page)
        if variant_id is not None:
            return cand_url, handle or extract_handle_and_variant_from_url(cand_url)[0], variant_id
    if first_url is None:
        return None, None, None
    handle, variant_id = extract_handle_and_variant_from_url(first_url)
    return first_url, handle, variant_id


async def list_catalog_dom_candidates(
    page: Page,
    store_origin: str,
    *,
    ssrf_guard: SSRFGuard,
    cached_recipe: CheckoutFlowRecipe | None = None,
) -> list[str]:
    """Return ordered, SSRF-validated product URLs scraped from the storefront/catalog DOM."""
    cached_urls: list[str] = []
    if cached_recipe and cached_recipe.product_handle:
        cached_url = (
            f"{store_origin}/products/{cached_recipe.product_handle}?variant={cached_recipe.variant_id}"
            if cached_recipe.variant_id
            else f"{store_origin}/products/{cached_recipe.product_handle}"
        )
        try:
            validated = await ssrf_guard.validate_url(cached_url)
            cached_urls.append(validated.normalized_url)
        except SSRFBlockedError:
            pass

    async def _collect_product_links() -> list[str]:
        try:
            raw_hrefs: list[str] = await page.eval_on_selector_all(
                "a[href*='/products/']",
                "els => els.map(e => e.getAttribute('href')).filter(Boolean)",
            )
            return raw_hrefs
        except PlaywrightError:
            return []

    hrefs = await _collect_product_links()

    if not hrefs:
        collection_candidates: list[str] = []
        try:
            coll_hrefs: list[str] = await page.eval_on_selector_all(
                "a[href*='/collections/']",
                "els => els.slice(0, 5).map(e => e.getAttribute('href')).filter(Boolean)",
            )
            for ch in coll_hrefs:
                collection_candidates.append(urljoin(store_origin, ch))
        except PlaywrightError:
            pass
        collection_candidates.append(f"{store_origin}/collections/all")

        for coll_url in collection_candidates[:2]:
            try:
                validated_coll = await ssrf_guard.validate_url(coll_url)
                await page.goto(validated_coll.normalized_url, wait_until="domcontentloaded")
                await page.wait_for_timeout(800)
                hrefs = await _collect_product_links()
                if hrefs:
                    break
            except (SSRFBlockedError, PlaywrightError):
                continue

    physical_urls: list[str] = []
    gift_card_urls: list[str] = []
    seen: set[str] = set()
    for href in hrefs:
        candidate = urljoin(store_origin, href)
        parsed = urlparse(candidate)
        if "/products/" not in parsed.path or parsed.path.endswith((".json", ".js")):
            continue
        try:
            validated = await ssrf_guard.validate_url(candidate)
        except SSRFBlockedError:
            continue
        if validated.normalized_url in seen:
            continue
        seen.add(validated.normalized_url)
        if "gift-card" in parsed.path.lower():
            gift_card_urls.append(validated.normalized_url)
        else:
            physical_urls.append(validated.normalized_url)

    return cached_urls + physical_urls + gift_card_urls


async def resolve_available_variant_on_product_page(
    page: Page,
    *,
    initial_variant_id: int | None = None,
) -> tuple[str | None, int | None]:
    """Extract `(product_handle, available_variant_id)` from PDP `.js`, `__NEXT_DATA__`, or form DOM."""
    handle, url_variant_id = extract_handle_and_variant_from_url(page.url)
    if initial_variant_id is not None:
        return handle, initial_variant_id
    if url_variant_id is not None:
        return handle, url_variant_id

    try:
        extracted: dict[str, Any] = await page.evaluate(
            """async () => {
                try {
                    const cleanPath = window.location.pathname.replace(/\\/+$/, '');
                    if (cleanPath.includes('/products/')) {
                        const r = await fetch(cleanPath + '.js', {
                            credentials: 'same-origin',
                            headers: { 'Accept': 'application/json' }
                        });
                        if (r.ok && (r.headers.get('content-type') || '').includes('json')) {
                            const p = await r.json();
                            if (p && Array.isArray(p.variants)) {
                                const avail = p.variants.find(v => v && v.available === true) || p.variants[0];
                                if (avail && avail.id) {
                                    return { handle: p.handle || null, variantId: Number(avail.id) };
                                }
                            }
                        }
                    }
                } catch (_) {}

                try {
                    const ndEl = document.getElementById('__NEXT_DATA__');
                    if (ndEl && ndEl.textContent) {
                        const nd = JSON.parse(ndEl.textContent);
                        const pd = nd?.props?.pageProps?.productData;
                        const prod = pd?.product;
                        if (prod && Array.isArray(prod.availableSizes)) {
                            const inStock = prod.availableSizes.find(
                                s => s && s.inStock === true && (s.inventoryQuantity === undefined || s.inventoryQuantity > 0)
                            );
                            if (inStock && inStock.id) {
                                return { handle: prod.handle || null, variantId: Number(inStock.id) };
                            }
                        }
                        if (pd && Array.isArray(pd.variants)) {
                            const v = pd.variants.find(x => x && (x.available === true || x.inStock === true));
                            if (v && v.id) {
                                return { handle: prod?.handle || null, variantId: Number(v.id) };
                            }
                        }
                    }
                } catch (_) {}

                try {
                    const metaVariants = window.ShopifyAnalytics?.meta?.product?.variants;
                    if (Array.isArray(metaVariants) && metaVariants.length > 0 && metaVariants[0].id) {
                        return { handle: null, variantId: Number(metaVariants[0].id) };
                    }
                } catch (_) {}

                for (const scriptEl of document.querySelectorAll('script[type="application/json"]')) {
                    try {
                        const parsed = JSON.parse(scriptEl.textContent || '');
                        const variants = Array.isArray(parsed?.variants)
                            ? parsed.variants
                            : (Array.isArray(parsed?.product?.variants) ? parsed.product.variants : null);
                        if (variants) {
                            const avail = variants.find(v => v && v.available !== false);
                            if (avail && avail.id) {
                                return {
                                    handle: parsed?.handle || parsed?.product?.handle || null,
                                    variantId: Number(avail.id),
                                };
                            }
                        }
                    } catch (_) {}
                }

                const idField = document.querySelector(
                    'form[action*="/cart/add"] [name="id"], input[name="id"], select[name="id"]'
                );
                if (idField && idField.value && /^\\d+$/.test(String(idField.value).trim())) {
                    return { handle: null, variantId: Number(String(idField.value).trim()) };
                }

                return { handle: null, variantId: null };
            }"""
        )
        resolved_handle = str(extracted.get("handle")).strip() if extracted.get("handle") else handle
        raw_vid = extracted.get("variantId")
        resolved_vid = (
            int(raw_vid) if isinstance(raw_vid, (int, float)) and int(raw_vid) > 0 else None
        )
        return resolved_handle or handle, resolved_vid
    except PlaywrightError:
        return handle, None

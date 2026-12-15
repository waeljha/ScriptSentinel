"""Self-healing Shopify checkout runner with objective `/cart.js` & CDP state verification.

Implements the resilient multi-strategy shopper funnel for ScriptSentinel:
1. Deterministic product discovery via `GET {shop_url}/products.json?limit=50` (`available == True`)
   with automatic catalog DOM scraping & variant metadata extraction fallback.
2. Non-blocking overlay/cookie/modal dismissal (`Escape` + ARIA/text heuristics ignoring cart/buy actions).
3. 4-stage self-healing Add-to-Cart cascade (`cache` -> `aria_button` -> `shopify_form_submit` ->
   `POST /cart/add.js`) verified objectively after every attempt via `fetch('/cart.js')` (`item_count > 0`).
4. 2-stage self-healing Checkout navigation (`drawer_or_cart_button` within 4s -> universal
   `{shop_url}/checkout` fallback) with strict domain whitelist, delivery/payment DOM form check,
   and CDP `Runtime.exceptionThrown` fatal error detection.
5. Anti-bot (`403`/`429`, Cloudflare Turnstile, Akamai Bot Manager, hCaptcha) vs incident isolation,
   fresh-`BrowserContext` consensus re-testing, and automatic JSONB `flows` recipe memorization/reset.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import parse_qs, urljoin, urlparse

import structlog
from playwright.async_api import (
    BrowserContext,
    CDPSession,
    Page,
    Response,
)
from playwright.async_api import Error as PlaywrightError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CheckoutFlow
from app.scanner.models import (
    CheckoutFlowRecipe,
    FunnelStepName,
    JSErrorRecord,
    ScanStatus,
    ViewportProfile,
)
from app.scanner.product_finder import find_available_product
from app.scanner.ssrf_guard import (
    SSRFBlockedError,
    SSRFGuard,
    is_bot_challenge,
    is_checkout_url_whitelisted,
)

logger = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Selectors & Regular Expressions
# ---------------------------------------------------------------------------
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

ATC_ARIA_NAME_RE = re.compile(
    r"add to (cart|bag|basket)|ajouter au panier|commander",
    re.IGNORECASE,
)

SHOPIFY_FORM_SUBMIT_SELECTOR = (
    'form[action*="/cart/add"] button[type="submit"], '
    'form[action*="/cart/add"] input[type="submit"]'
)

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


# ---------------------------------------------------------------------------
# Flow Memorization Repository (`flows` JSONB)
# ---------------------------------------------------------------------------
class FlowRepository(Protocol):
    """Persistence interface for self-healing checkout recipes (`flows`)."""

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        """Return a valid memorized recipe for `store_domain`, or `None` if absent/invalid."""

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        """Persist or update a winning self-healing recipe for `store_domain`."""

    async def reset_recipe(self, store_domain: str) -> None:
        """Invalidate and clear a cached recipe after a replay failure."""


class InMemoryFlowRepository:
    """In-memory `FlowRepository` for standalone CLI executions and unit tests."""

    def __init__(self) -> None:
        self._recipes: dict[str, CheckoutFlowRecipe] = {}
        self.reset_count: int = 0
        self.save_count: int = 0

    @staticmethod
    def _norm(domain: str) -> str:
        return (domain or "").strip().lower().rstrip(".")

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        return self._recipes.get(self._norm(store_domain))

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        self._recipes[self._norm(store_domain)] = recipe
        self.save_count += 1

    async def reset_recipe(self, store_domain: str) -> None:
        key = self._norm(store_domain)
        if key in self._recipes:
            del self._recipes[key]
        self.reset_count += 1


class SQLAlchemyFlowRepository:
    """Async SQLAlchemy repository persisting winning funnel recipes in `flows` JSONB."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _norm(domain: str) -> str:
        return (domain or "").strip().lower().rstrip(".")

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return None
        stmt = select(CheckoutFlow).where(
            CheckoutFlow.store_domain == norm_domain,
            CheckoutFlow.is_valid.is_(True),
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None or not row.recipe:
            return None
        try:
            return CheckoutFlowRecipe.model_validate(row.recipe)
        except ValueError:
            return None

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return
        now = datetime.now(UTC)
        payload = recipe.model_dump(mode="json")

        stmt = select(CheckoutFlow).where(CheckoutFlow.store_domain == norm_domain)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = CheckoutFlow(
                store_id=store_id,
                store_domain=norm_domain,
                recipe=payload,
                is_valid=True,
                failure_count=0,
                last_succeeded_at=now,
            )
            self._session.add(row)
        else:
            if store_id is not None and row.store_id is None:
                row.store_id = store_id
            row.recipe = payload
            row.is_valid = True
            row.failure_count = 0
            row.last_succeeded_at = now
            row.updated_at = now
        await self._session.flush()

    async def reset_recipe(self, store_domain: str) -> None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return
        stmt = select(CheckoutFlow).where(CheckoutFlow.store_domain == norm_domain)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is not None:
            now = datetime.now(UTC)
            row.recipe = {}
            row.is_valid = False
            row.failure_count = (row.failure_count or 0) + 1
            row.last_failed_at = now
            row.updated_at = now
            await self._session.flush()


# ---------------------------------------------------------------------------
# Step Execution Data Structures
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class CartStateProof:
    """Objective result of checking cart contents via `/cart.js` (or headless Storefront fallback)."""

    has_items: bool
    item_count: int
    cart_js_supported: bool
    proof_source: str


@dataclass(slots=True)
class AddToCartOutcome:
    """Detailed outcome of the 4-stage self-healing Add-to-Cart cascade."""

    success: bool
    strategy: str | None = None
    selector: str | None = None
    item_count: int = 0
    proof_source: str = "none"
    variant_id: int | None = None
    cache_failed: bool = False
    attempts_log: list[str] = field(default_factory=list)
    error: str | None = None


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


@dataclass(slots=True)
class CDPExceptionTracker:
    """Tracks runtime JS exceptions emitted over CDP `Runtime.exceptionThrown`."""

    session: CDPSession | None = None
    exceptions_by_step: dict[FunnelStepName, list[str]] = field(default_factory=dict)

    def record(self, step: FunnelStepName, message: str) -> None:
        cleaned = (message or "").strip()
        if not cleaned:
            return
        bucket = self.exceptions_by_step.setdefault(step, [])
        if cleaned not in bucket:
            bucket.append(cleaned)

    def get_step_exceptions(self, step: FunnelStepName) -> list[str]:
        return list(self.exceptions_by_step.get(step, []))

    async def detach_safely(self) -> None:
        if self.session is not None:
            try:
                await self.session.detach()
            except PlaywrightError:
                pass
            finally:
                self.session = None


# ---------------------------------------------------------------------------
# CDP Session Wiring
# ---------------------------------------------------------------------------
async def attach_cdp_exception_listener(
    context: BrowserContext,
    page: Page,
    *,
    get_current_step: Callable[[], FunnelStepName],
    viewport: ViewportProfile,
    js_errors: list[JSErrorRecord],
) -> CDPExceptionTracker:
    """Attach a Chromium CDP `Runtime.exceptionThrown` listener deduplicated against `pageerror`."""
    tracker = CDPExceptionTracker()
    try:
        cdp = await context.new_cdp_session(page)
        await cdp.send("Runtime.enable")
        tracker.session = cdp

        def _on_exception_thrown(params: dict[str, Any]) -> None:
            details = params.get("exceptionDetails")
            if not isinstance(details, dict):
                return
            exc_obj = details.get("exception")
            description = ""
            if isinstance(exc_obj, dict):
                description = str(exc_obj.get("description") or exc_obj.get("value") or "").strip()
            text = str(details.get("text") or "").strip()
            msg = description or text
            if not msg:
                return

            step = get_current_step()
            tracker.record(step, msg)

            # Deduplicate against Playwright `pageerror` on the same step
            already_recorded = any(
                existing.step == step
                and (msg in existing.message or existing.message in msg)
                for existing in js_errors
            )
            if not already_recorded:
                js_errors.append(
                    JSErrorRecord(
                        message=msg,
                        name=str(exc_obj.get("className")) if isinstance(exc_obj, dict) and exc_obj.get("className") else "RuntimeException",
                        stack=description or None,
                        source="cdp:Runtime.exceptionThrown",
                        step=step,
                        viewport=viewport,
                    )
                )

        cdp.on("Runtime.exceptionThrown", _on_exception_thrown)
    except PlaywrightError as exc:
        logger.debug("cdp_session_attach_skipped", error=str(exc))

    return tracker


# ---------------------------------------------------------------------------
# 1. Product Discovery & DOM Catalog Fallback Helpers
# ---------------------------------------------------------------------------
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

    # If homepage carries no direct `/products/` anchors, visit `/collections/all` or first collection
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

    # Prefer physical products ahead of digital gift-cards to validate real variant/shipping flows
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
                // 1. Classic Shopify /products/<handle>.js endpoint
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

                // 2. Headless Next.js (__NEXT_DATA__ e.g. Gymshark availableSizes / variants)
                try {
                    const ndEl = document.getElementById('__NEXT_DATA__');
                    if (ndEl && ndEl.textContent) {
                        const nd = JSON.parse(ndEl.textContent);
                        const pd = nd?.props?.pageProps?.productData;
                        const prod = pd?.product;
                        if (prod && Array.isArray(prod.availableSizes)) {
                            const inStock = prod.availableSizes.find(s => s && s.inStock === true && (s.inventoryQuantity === undefined || s.inventoryQuantity > 0));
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

                // 3. ShopifyAnalytics / embedded product JSON scripts
                try {
                    const metaVariants = window.ShopifyAnalytics?.meta?.product?.variants;
                    if (Array.isArray(metaVariants) && metaVariants.length > 0 && metaVariants[0].id) {
                        return { handle: null, variantId: Number(metaVariants[0].id) };
                    }
                } catch (_) {}

                for (const scriptEl of document.querySelectorAll('script[type="application/json"]')) {
                    try {
                        const parsed = JSON.parse(scriptEl.textContent || '');
                        const variants = Array.isArray(parsed?.variants) ? parsed.variants : (Array.isArray(parsed?.product?.variants) ? parsed.product.variants : null);
                        if (variants) {
                            const avail = variants.find(v => v && v.available !== false);
                            if (avail && avail.id) {
                                return { handle: parsed?.handle || parsed?.product?.handle || null, variantId: Number(avail.id) };
                            }
                        }
                    } catch (_) {}
                }

                // 4. Standard Shopify form input/select[name="id"]
                const idField = document.querySelector('form[action*="/cart/add"] [name="id"], input[name="id"], select[name="id"]');
                if (idField && idField.value && /^\\d+$/.test(String(idField.value).trim())) {
                    return { handle: null, variantId: Number(String(idField.value).trim()) };
                }

                return { handle: null, variantId: null };
            }"""
        )
        resolved_handle = str(extracted.get("handle")).strip() if extracted.get("handle") else handle
        raw_vid = extracted.get("variantId")
        resolved_vid = int(raw_vid) if isinstance(raw_vid, (int, float)) and int(raw_vid) > 0 else None
        return resolved_handle or handle, resolved_vid
    except PlaywrightError:
        return handle, None


# ---------------------------------------------------------------------------
# 2. Resilient Non-Blocking Modal Dismissal (`dismiss_modals`)
# ---------------------------------------------------------------------------
async def dismiss_modals(page: Page, *, send_escape: bool = True) -> list[str]:
    """Non-blocking cleanup of cookie banners, geo popups, and marketing modals.

    - Presses `Escape` (when `send_escape=True`).
    - Clicks visible buttons matching `/accept|agree|accepter|tout accepter|autoriser|close|fermer|no thanks|non merci|dismiss/i`
      while strictly ignoring purchase, add-to-cart, checkout, and cart-drawer close controls.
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

                    // Never click close buttons inside a cart/minibag drawer or product form
                    if (el.closest('form[action*="/cart"], [id*="cart" i], [class*="cart-drawer" i], [class*="minicart" i], [data-testid*="miniBag" i], [data-testid*="cart" i]')) {
                        continue;
                    }

                    // Only click if inside a dialog/banner/modal/overlay OR explicit cookie/close button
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


# ---------------------------------------------------------------------------
# 3. Objective Cart Verification (`/cart.js`) & Self-Healing Add-to-Cart
# ---------------------------------------------------------------------------
async def verify_cart_state(page: Page) -> CartStateProof:
    """Verify cart `item_count > 0` objectively via `fetch('/cart.js')`.

    - On all Shopify themes where `/cart.js` returns JSON, `item_count > 0` is strictly authoritative:
      if `item_count == 0`, returns `has_items=False` regardless of DOM state.
    - Only when `/cart.js` itself is absent/non-JSON (e.g., Headless Next.js/Storefront GraphQL
      storefronts like Gymshark or offline DOM-only mocks) do we inspect headless Shopify Cart proof.
    """
    try:
        cart_data: dict[str, Any] = await page.evaluate(
            """async () => {
                try {
                    const response = await fetch('/cart.js', {
                        credentials: 'same-origin',
                        headers: { 'Accept': 'application/json' },
                        cache: 'no-store',
                    });
                    const payload = await response.json();
                    if (payload && typeof payload.item_count === 'number') {
                        return {
                            supported: true,
                            item_count: payload.item_count,
                        };
                    }
                    return { supported: false, item_count: 0 };
                } catch (err) {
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

    # Headless Shopify Storefront API / offline non-`/cart.js` fallback proof
    try:
        headless_proof: dict[str, Any] = await page.evaluate(
            """() => {
                const isVisible = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                };

                // 1. Shopify Storefront API cart permalink (`https://checkout.../cart/c/<token>`)
                const cartPermalink = Array.from(
                    document.querySelectorAll('a[href*="/cart/c/"], a[href*="/checkouts/"], [data-testid*="miniBag-checkout" i]')
                ).find(isVisible);
                if (cartPermalink) {
                    return { has_items: true, count: 1, source: 'headless_checkout_permalink' };
                }

                // 2. Navigated directly to `/cart` with an active checkout trigger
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

    return CartStateProof(
        has_items=False,
        item_count=0,
        cart_js_supported=False,
        proof_source="none",
    )


async def _select_available_variant_option_if_needed(page: Page) -> str | None:
    """Select an available size/variant pill on headless/custom PDPs when none is active."""
    size_selectors = (
        "[data-testid^='pdp-size-'][data-testid$='-select']:not([disabled]):not([aria-disabled='true'])",
        "fieldset [role='radio']:not([aria-disabled='true']):not([disabled])",
        ".product-form__input input[type='radio']:not([disabled]) + label",
        "[data-option-value]:not([disabled]):not(.sold-out):not(.disabled)",
    )
    for sel in size_selectors:
        try:
            loc = page.locator(sel)
            total = await loc.count()
            for idx in range(min(total, 8)):
                candidate = loc.nth(idx)
                if not await candidate.is_visible():
                    continue
                cls = (await candidate.get_attribute("class") or "").lower()
                if "out-of-stock" in cls or "sold-out" in cls or "unavailable" in cls:
                    continue
                await candidate.scroll_into_view_if_needed(timeout=1_500)
                await candidate.click(timeout=2_000)
                await page.wait_for_timeout(350)
                return sel
        except PlaywrightError:
            continue
    return None


async def _inject_cart_add_js(page: Page, variant_id: int) -> tuple[bool, str]:
    """Execute native Shopify `POST /cart/add.js` inside the page context."""
    try:
        res: dict[str, Any] = await page.evaluate(
            """async (vid) => {
                try {
                    const resp = await fetch('/cart/add.js', {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: {
                            'Content-Type': 'application/json',
                            'Accept': 'application/json',
                            'X-Requested-With': 'XMLHttpRequest',
                        },
                        body: JSON.stringify({ items: [{ id: Number(vid), quantity: 1 }] }),
                    });
                    return { ok: resp.ok, status: resp.status };
                } catch (err) {
                    return { ok: false, status: 0, error: String(err) };
                }
            }""",
            variant_id,
        )
        ok = bool(res.get("ok"))
        detail = f"HTTP {res.get('status')}" if res.get("status") else str(res.get("error") or "fetch_error")
        return ok, detail
    except PlaywrightError as exc:
        return False, str(exc)


async def add_to_cart_self_healing(
    page: Page,
    *,
    variant_id: int | None = None,
    cached_recipe: CheckoutFlowRecipe | None = None,
) -> AddToCartOutcome:
    """Execute the 4-stage self-healing Add-to-Cart cascade with `/cart.js` verification after each step."""
    attempts_log: list[str] = []
    cache_failed = False

    _, resolved_variant_id = await resolve_available_variant_on_product_page(
        page, initial_variant_id=variant_id
    )
    effective_variant_id = variant_id or resolved_variant_id

    # ------------------------------------------------------------------
    # Stage 0: Cached Flow Recipe (`flows` JSONB)
    # ------------------------------------------------------------------
    if cached_recipe and cached_recipe.atc_strategy:
        await dismiss_modals(page)
        cached_vid = effective_variant_id or cached_recipe.variant_id
        if cached_recipe.atc_strategy == "cart_add_js_api" and cached_vid is not None:
            api_ok, api_detail = await _inject_cart_add_js(page, cached_vid)
            await page.wait_for_timeout(300)
            proof = await verify_cart_state(page)
            attempts_log.append(
                f"step0_cache(cart_add_js_api:{cached_vid}) -> {api_detail}, item_count={proof.item_count}"
            )
            if api_ok and proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="cart_add_js_api",
                    selector=None,
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=cached_vid,
                    attempts_log=attempts_log,
                )
        elif cached_recipe.atc_selector:
            try:
                loc = page.locator(cached_recipe.atc_selector).first
                if await loc.count() > 0 and await loc.is_visible():
                    await loc.scroll_into_view_if_needed(timeout=2_000)
                    await loc.click(timeout=3_500)
                    await page.wait_for_timeout(900)
                    proof = await verify_cart_state(page)
                    if not proof.has_items and await _select_available_variant_option_if_needed(page):
                        await loc.click(timeout=3_500)
                        await page.wait_for_timeout(1_200)
                        proof = await verify_cart_state(page)
                    attempts_log.append(
                        f"step0_cache({cached_recipe.atc_selector}) -> item_count={proof.item_count}"
                    )
                    if proof.has_items:
                        return AddToCartOutcome(
                            success=True,
                            strategy=cached_recipe.atc_strategy,
                            selector=cached_recipe.atc_selector,
                            item_count=proof.item_count,
                            proof_source=proof.proof_source,
                            variant_id=effective_variant_id,
                            attempts_log=attempts_log,
                        )
                else:
                    attempts_log.append(f"step0_cache({cached_recipe.atc_selector}) -> not_visible")
            except PlaywrightError as exc:
                attempts_log.append(f"step0_cache({cached_recipe.atc_selector}) -> error:{exc}")

        cache_failed = True

    # ------------------------------------------------------------------
    # Stage 1: Semantic ARIA Button
    # ------------------------------------------------------------------
    await dismiss_modals(page)
    try:
        aria_buttons = page.get_by_role("button", name=ATC_ARIA_NAME_RE)
        count = await aria_buttons.count()
        clicked_aria = False
        derived_selector: str | None = None

        for idx in range(min(count, 5)):
            btn = aria_buttons.nth(idx)
            if not await btn.is_visible() or not await btn.is_enabled():
                continue
            testid = await btn.get_attribute("data-testid")
            btn_id = await btn.get_attribute("id")
            if testid:
                derived_selector = f'[data-testid="{testid}"]'
            elif btn_id:
                derived_selector = f"#{btn_id}"
            else:
                derived_selector = 'button[name="add"]' if (await btn.get_attribute("name")) == "add" else None

            await btn.scroll_into_view_if_needed(timeout=2_000)
            await btn.click(timeout=4_000)
            clicked_aria = True
            await page.wait_for_timeout(1_000)
            proof = await verify_cart_state(page)

            # If click didn't increment cart because a size option wasn't selected in SPA state,
            # select the first available size pill and retry the ARIA button once.
            if not proof.has_items:
                selected_size = await _select_available_variant_option_if_needed(page)
                if selected_size and await btn.is_visible() and await btn.is_enabled():
                    await btn.click(timeout=4_000)
                    await page.wait_for_timeout(1_400)
                    proof = await verify_cart_state(page)

            attempts_log.append(
                f"step1_aria_button({derived_selector or 'role=button'}) -> item_count={proof.item_count} ({proof.proof_source})"
            )
            if proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="aria_button",
                    selector=derived_selector,
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=effective_variant_id,
                    cache_failed=cache_failed,
                    attempts_log=attempts_log,
                )
            break

        if not clicked_aria:
            attempts_log.append("step1_aria_button -> no_visible_button")
    except PlaywrightError as exc:
        attempts_log.append(f"step1_aria_button -> error:{exc}")

    # ------------------------------------------------------------------
    # Stage 2: Standard Shopify Form Submit (`form[action*="/cart/add"]`)
    # ------------------------------------------------------------------
    await dismiss_modals(page)
    try:
        form_submits = page.locator(SHOPIFY_FORM_SUBMIT_SELECTOR)
        submit_count = await form_submits.count()
        clicked_form = False

        for idx in range(min(submit_count, 5)):
            sub = form_submits.nth(idx)
            if not await sub.is_visible() or not await sub.is_enabled():
                continue
            await sub.scroll_into_view_if_needed(timeout=2_000)
            await sub.click(timeout=4_000)
            clicked_form = True
            await page.wait_for_timeout(1_000)
            proof = await verify_cart_state(page)
            attempts_log.append(
                f"step2_shopify_form_submit -> item_count={proof.item_count} ({proof.proof_source})"
            )
            if proof.has_items:
                return AddToCartOutcome(
                    success=True,
                    strategy="shopify_form_submit",
                    selector=SHOPIFY_FORM_SUBMIT_SELECTOR,
                    item_count=proof.item_count,
                    proof_source=proof.proof_source,
                    variant_id=effective_variant_id,
                    cache_failed=cache_failed,
                    attempts_log=attempts_log,
                )
            break

        if not clicked_form:
            attempts_log.append("step2_shopify_form_submit -> no_visible_submit")
    except PlaywrightError as exc:
        attempts_log.append(f"step2_shopify_form_submit -> error:{exc}")

    # ------------------------------------------------------------------
    # Stage 3: Native Shopify AJAX API Fallback (`POST /cart/add.js`)
    # ------------------------------------------------------------------
    if effective_variant_id is None:
        _, effective_variant_id = await resolve_available_variant_on_product_page(page)

    if effective_variant_id is not None:
        api_ok, api_detail = await _inject_cart_add_js(page, effective_variant_id)
        await page.wait_for_timeout(350)
        proof = await verify_cart_state(page)
        attempts_log.append(
            f"step3_cart_add_js_api(variant_id={effective_variant_id}) -> {api_detail}, "
            f"item_count={proof.item_count} ({proof.proof_source})"
        )
        if proof.has_items:
            return AddToCartOutcome(
                success=True,
                strategy="cart_add_js_api",
                selector=None,
                item_count=proof.item_count,
                proof_source=proof.proof_source,
                variant_id=effective_variant_id,
                cache_failed=cache_failed,
                attempts_log=attempts_log,
            )
    else:
        attempts_log.append("step3_cart_add_js_api -> skipped_missing_variant_id")

    final_proof = await verify_cart_state(page)
    if final_proof.has_items:
        return AddToCartOutcome(
            success=True,
            strategy="post_cascade_verified",
            selector=None,
            item_count=final_proof.item_count,
            proof_source=final_proof.proof_source,
            variant_id=effective_variant_id,
            cache_failed=cache_failed,
            attempts_log=attempts_log,
        )

    return AddToCartOutcome(
        success=False,
        item_count=0,
        proof_source=final_proof.proof_source,
        variant_id=effective_variant_id,
        cache_failed=cache_failed,
        attempts_log=attempts_log,
        error=(
            "All 4 Add-to-Cart strategies failed and cart verification confirmed item_count == 0 "
            f"({'; '.join(attempts_log)})."
        ),
    )


# ---------------------------------------------------------------------------
# 4. Self-Healing Checkout Navigation & DOM/CDP Verification
# ---------------------------------------------------------------------------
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

    # Reject bounces back to `/cart` (empty cart redirect) or storefront product/password pages
    if path.rstrip("/") == "/cart" or "/password" in path or "/products/" in path:
        return True, False, f"Navigation settled on non-checkout storefront path '{path}'."

    is_core_checkout_host = (
        host == "checkout.shopify.com"
        or host == "shop.app"
        or host.endswith(".shop.app")
        or host == "checkout.stripe.com"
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
                    formCount,
                    inputCount,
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
        # 1. CSS checkout selectors (drawer or page)
        for selector in CHECKOUT_CSS_SELECTORS:
            try:
                matches = page.locator(selector)
                cnt = await matches.count()
                for idx in range(min(cnt, 4)):
                    loc = matches.nth(idx)
                    if not await loc.is_visible():
                        continue
                    href = await loc.get_attribute("href")
                    if href:
                        resolved_href = urljoin(page.url or store_origin, href)
                        if not record_hop(resolved_href, None):
                            try:
                                await loc.click(timeout=2_500)
                            except PlaywrightError:
                                pass
                            return True, selector, None

                    await loc.scroll_into_view_if_needed(timeout=1_500)
                    try:
                        await loc.click(timeout=4_000)
                    except PlaywrightError:
                        pass
                    return True, selector, None
            except PlaywrightError:
                continue

        # 2. Semantic ARIA role button/link (`/checkout|commander|paiement|procéder/i`)
        for role in ("link", "button"):
            try:
                role_matches = page.get_by_role(role, name=CHECKOUT_ROLE_TEXT_RE)
                cnt = await role_matches.count()
                for idx in range(min(cnt, 4)):
                    loc = role_matches.nth(idx)
                    if not await loc.is_visible():
                        continue
                    href = await loc.get_attribute("href")
                    if href:
                        resolved_href = urljoin(page.url or store_origin, href)
                        if not record_hop(resolved_href, None):
                            try:
                                await loc.click(timeout=2_500)
                            except PlaywrightError:
                                pass
                            return True, f"role={role}", None

                    testid = await loc.get_attribute("data-testid")
                    replay_sel = f'[data-testid="{testid}"]' if testid else None
                    await loc.scroll_into_view_if_needed(timeout=1_500)
                    try:
                        await loc.click(timeout=4_000)
                    except PlaywrightError:
                        pass
                    return True, replay_sel, None
            except PlaywrightError:
                continue

        # If no drawer button appeared after initial poll and budget remains, check `/cart` once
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

    async def _settle() -> None:
        if settle_fn is not None:
            await settle_fn(page)
        else:
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=5_000)
            except PlaywrightError:
                pass
            await page.wait_for_timeout(600)

    # ------------------------------------------------------------------
    # Stage 0: Cached Checkout Strategy (`flows` JSONB)
    # ------------------------------------------------------------------
    if cached_recipe and cached_recipe.checkout_strategy:
        if cached_recipe.checkout_strategy == "direct_checkout_url":
            target = f"{store_origin}/checkout"
            try:
                last_nav_response = await page.goto(target, wait_until="domcontentloaded")
            except PlaywrightError:
                last_nav_response = None
            await _settle()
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
                page,
                store_domain=store_domain,
                last_response=last_nav_response,
                cdp_tracker=cdp_tracker,
            )
            attempts_log.append(f"step0_cache(direct_checkout_url) -> reached={ver.reached} ({page.url})")
            if ver.bot_challenge or ver.reached:
                return CheckoutNavigationOutcome(
                    success=ver.reached,
                    strategy="direct_checkout_url",
                    selector=None,
                    final_url=ver.final_url,
                    bot_challenge=ver.bot_challenge,
                    verification=ver,
                    attempts_log=attempts_log,
                    error=None if ver.reached else ver.reason,
                )
            cache_failed = True
        elif cached_recipe.checkout_selector:
            try:
                loc = page.locator(cached_recipe.checkout_selector).first
                if await loc.count() > 0 and await loc.is_visible():
                    href = await loc.get_attribute("href")
                    if href:
                        record_hop(urljoin(page.url or store_origin, href), None)
                    await loc.click(timeout=3_000)
                    await _settle()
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
                        page,
                        store_domain=store_domain,
                        last_response=None,
                        cdp_tracker=cdp_tracker,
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
            cache_failed = True

    # ------------------------------------------------------------------
    # Stage 1: Visible Checkout Button/Link in Drawer or `/cart` (<= 4s)
    # ------------------------------------------------------------------
    clicked, used_selector, nav_resp = await _try_click_checkout_trigger_within_budget(
        page,
        store_origin=store_origin,
        record_hop=record_hop,
        budget_seconds=4.0,
    )
    if clicked:
        await _settle()
        if is_hijack_detected():
            attempts_log.append(f"step1_drawer_or_cart_button({used_selector}) -> hijack_blocked")
            return CheckoutNavigationOutcome(
                success=False,
                strategy="drawer_or_cart_button",
                selector=used_selector,
                final_url=page.url,
                hijack_detected=True,
                cache_failed=cache_failed,
                attempts_log=attempts_log,
                error="Checkout Hijacking detected: external redirect blocked.",
            )

        ver = await verify_checkout_dom_and_state(
            page,
            store_domain=store_domain,
            last_response=nav_resp,
            cdp_tracker=cdp_tracker,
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

    # ------------------------------------------------------------------
    # Stage 2: Universal Shopify Direct Checkout URL (`{shop_url}/checkout`)
    # ------------------------------------------------------------------
    direct_checkout_url = f"{store_origin}/checkout"
    record_hop(direct_checkout_url, None)
    try:
        last_nav_response = await page.goto(direct_checkout_url, wait_until="domcontentloaded")
    except PlaywrightError as exc:
        last_nav_response = None
        if is_hijack_detected():
            attempts_log.append("step2_direct_checkout_url -> hijack_blocked")
            return CheckoutNavigationOutcome(
                success=False,
                strategy="direct_checkout_url",
                final_url=page.url,
                hijack_detected=True,
                cache_failed=cache_failed,
                attempts_log=attempts_log,
                error="Checkout Hijacking detected: external redirect blocked.",
            )
        attempts_log.append(f"step2_direct_checkout_url -> nav_error:{exc}")

    await _settle()
    if is_hijack_detected():
        attempts_log.append("step2_direct_checkout_url -> hijack_blocked")
        return CheckoutNavigationOutcome(
            success=False,
            strategy="direct_checkout_url",
            final_url=page.url,
            hijack_detected=True,
            cache_failed=cache_failed,
            attempts_log=attempts_log,
            error="Checkout Hijacking detected: external redirect blocked.",
        )

    ver = await verify_checkout_dom_and_state(
        page,
        store_domain=store_domain,
        last_response=last_nav_response,
        cdp_tracker=cdp_tracker,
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


# ---------------------------------------------------------------------------
# Standalone CLI Runner (`python -m app.scanner.checkout_runner <shop_url>`)
# ---------------------------------------------------------------------------
async def run_cli_audit(
    shop_url: str,
    *,
    viewports: tuple[ViewportProfile, ...] = (ViewportProfile.DESKTOP,),
    headless: bool = True,
    artifacts_dir: Path | None = None,
) -> int:
    """Execute a live self-healing checkout audit from the CLI and print detailed step-by-step telemetry."""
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
        print(f"[1/6] SSRF & DNS Validation : PASS -> origin={validated.origin} ips={list(validated.resolved_ips)}")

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
    parser.add_argument("shop_url", help="HTTPS URL of the Shopify store to scan (e.g. https://fr.gymshark.com)")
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
    raise SystemExit(asyncio.run(run_cli_audit(cli_args.shop_url, viewports=vps, headless=not cli_args.headed)))

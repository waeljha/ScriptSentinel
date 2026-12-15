"""Self-healing deterministic Shopify product discovery via `/products.json?limit=50`."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

import httpx

from app.scanner.ssrf_guard import SSRFGuard, is_bot_challenge

DEFAULT_SHOPPER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/134.0.0.0 Safari/537.36"
    ),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9,fr;q=0.8",
}


class DiscoveryStatus(StrEnum):
    """Outcome of querying a Shopify store's `/products.json` catalog."""

    FOUND = "found"
    PASSWORD_PROTECTED = "password_protected"
    BOT_CHALLENGE = "bot_challenge"
    FALLBACK_DOM = "fallback_dom"


@dataclass(frozen=True, slots=True)
class ProductDiscoveryResult:
    """Discovered in-stock Shopify product variant or fallback signal."""

    status: DiscoveryStatus
    product_url: str | None = None
    product_title: str | None = None
    product_handle: str | None = None
    variant_id: int | None = None
    variant_price: str | None = None
    reason: str | None = None


def _extract_available_variant(
    product: dict[str, Any],
    *,
    origin: str,
    preferred_variant_id: int | None = None,
) -> ProductDiscoveryResult | None:
    handle = str(product.get("handle") or "").strip()
    if not handle:
        return None
    variants = product.get("variants") or []
    if not isinstance(variants, list):
        return None

    # Check preferred cached variant first if it is strictly available == True
    if preferred_variant_id is not None:
        for variant in variants:
            if not isinstance(variant, dict):
                continue
            raw_id = variant.get("id")
            vid = int(raw_id) if isinstance(raw_id, (int, str)) and str(raw_id).isdigit() else None
            if vid == preferred_variant_id and variant.get("available") is True:
                return ProductDiscoveryResult(
                    status=DiscoveryStatus.FOUND,
                    product_url=f"{origin}/products/{handle}?variant={vid}",
                    product_title=str(product.get("title") or handle),
                    product_handle=handle,
                    variant_id=vid,
                    variant_price=(
                        str(variant.get("price")) if variant.get("price") is not None else None
                    ),
                )

    for variant in variants:
        if not isinstance(variant, dict):
            continue
        if variant.get("available") is True:
            raw_id = variant.get("id")
            variant_id = (
                int(raw_id) if isinstance(raw_id, (int, str)) and str(raw_id).isdigit() else None
            )
            product_url = (
                f"{origin}/products/{handle}?variant={variant_id}"
                if variant_id is not None
                else f"{origin}/products/{handle}"
            )
            return ProductDiscoveryResult(
                status=DiscoveryStatus.FOUND,
                product_url=product_url,
                product_title=str(product.get("title") or handle),
                product_handle=handle,
                variant_id=variant_id,
                variant_price=(
                    str(variant.get("price")) if variant.get("price") is not None else None
                ),
            )
    return None


async def find_available_product(
    store_url: str,
    *,
    ssrf_guard: SSRFGuard | None = None,
    client: httpx.AsyncClient | None = None,
    limit: int = 50,
    timeout: float = 15.0,
    preferred_handle: str | None = None,
    preferred_variant_id: int | None = None,
) -> ProductDiscoveryResult:
    """Query `GET {store_url}/products.json?limit=50` to locate an in-stock variant (`available == True`).

    Gracefully detects:
    - Password-protected storefronts (`/password`)
    - Cloudflare / Akamai / hCaptcha anti-bot interstitials (`bot_challenge`)
    - Disabled `/products.json` endpoints or sold-out catalogs (`fallback_dom`)
    """
    guard = ssrf_guard or SSRFGuard()
    validated = await guard.validate_url(store_url)
    catalog_url = f"{validated.origin}/products.json?limit={limit}"

    try:
        response = await guard.safe_get(
            catalog_url,
            client=client,
            headers=DEFAULT_SHOPPER_HEADERS,
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        return ProductDiscoveryResult(
            status=DiscoveryStatus.FALLBACK_DOM,
            reason=f"Network error querying /products.json: {exc}",
        )

    final_path = urlparse(str(response.url)).path.lower()
    if "/password" in final_path:
        return ProductDiscoveryResult(
            status=DiscoveryStatus.PASSWORD_PROTECTED,
            reason="Store redirected to /password protection page.",
        )

    body_preview = response.text[:4096]
    if is_bot_challenge(
        status_code=response.status_code,
        headers=dict(response.headers),
        body_snippet=body_preview,
        strict_http_block=False,
    ):
        return ProductDiscoveryResult(
            status=DiscoveryStatus.BOT_CHALLENGE,
            reason="Anti-bot challenge detected while querying /products.json.",
        )

    if response.status_code != 200:
        return ProductDiscoveryResult(
            status=DiscoveryStatus.FALLBACK_DOM,
            reason=f"/products.json returned HTTP {response.status_code}; falling back to DOM discovery.",
        )

    try:
        payload = response.json()
    except ValueError:
        return ProductDiscoveryResult(
            status=DiscoveryStatus.FALLBACK_DOM,
            reason="/products.json returned non-JSON payload; falling back to DOM discovery.",
        )

    products = payload.get("products") if isinstance(payload, dict) else None
    if not isinstance(products, list) or not products:
        return ProductDiscoveryResult(
            status=DiscoveryStatus.FALLBACK_DOM,
            reason="/products.json returned an empty product list; falling back to DOM discovery.",
        )

    # 1. If a cached flow product_handle/variant_id exists, check if it is still in stock
    if preferred_handle:
        for product in products:
            if isinstance(product, dict) and str(product.get("handle") or "").strip() == preferred_handle:
                matched = _extract_available_variant(
                    product,
                    origin=validated.origin,
                    preferred_variant_id=preferred_variant_id,
                )
                if matched is not None:
                    return matched

    # 2. Deterministically pick the first product variant with `available == True`
    #    (preferring non-gift-card physical products first when available)
    non_gift_cards = [
        p
        for p in products
        if isinstance(p, dict)
        and "gift-card" not in str(p.get("handle") or "").lower()
        and "gift_card" not in str(p.get("product_type") or "").lower()
    ]
    ordered_candidates = non_gift_cards + [
        p for p in products if isinstance(p, dict) and p not in non_gift_cards
    ]

    for product in ordered_candidates:
        matched = _extract_available_variant(product, origin=validated.origin)
        if matched is not None:
            return matched

    return ProductDiscoveryResult(
        status=DiscoveryStatus.FALLBACK_DOM,
        reason=f"No variant with available=true found in first {limit} products; falling back to DOM discovery.",
    )

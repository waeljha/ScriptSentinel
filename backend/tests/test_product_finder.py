"""Unit tests for self-healing Shopify product discovery via `/products.json`."""

from __future__ import annotations

import httpx

from app.scanner.product_finder import DiscoveryStatus, find_available_product
from app.scanner.ssrf_guard import SSRFGuard


async def _public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


async def test_finds_first_available_variant_skipping_sold_out() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://boutique.example.com/products.json?limit=50"
        return httpx.Response(
            200,
            json={
                "products": [
                    {
                        "id": 100,
                        "title": "Sold Out Jacket",
                        "handle": "sold-out-jacket",
                        "variants": [{"id": 1001, "available": False, "price": "99.00"}],
                    },
                    {
                        "id": 200,
                        "title": "Classic Hoodie",
                        "handle": "classic-hoodie",
                        "variants": [
                            {"id": 2001, "available": False, "price": "59.00"},
                            {"id": 2002, "available": True, "price": "59.00"},
                        ],
                    },
                ]
            },
        )

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
        )

    assert result.status == DiscoveryStatus.FOUND
    assert result.product_url == "https://boutique.example.com/products/classic-hoodie?variant=2002"
    assert result.variant_id == 2002
    assert result.product_title == "Classic Hoodie"


async def test_detects_password_protected_store() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/products.json":
            return httpx.Response(302, headers={"Location": "https://boutique.example.com/password"})
        return httpx.Response(200, text="<html><body>Enter store using password</body></html>")

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
        )

    assert result.status == DiscoveryStatus.PASSWORD_PROTECTED


async def test_detects_cloudflare_bot_challenge() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"cf-mitigated": "challenge", "cf-ray": "9999-PAR"},
            text="<html><title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/h/b'></script></html>",
        )

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
        )

    assert result.status == DiscoveryStatus.BOT_CHALLENGE


async def test_falls_back_to_dom_when_products_json_disabled() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not Found")

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
        )

    assert result.status == DiscoveryStatus.FALLBACK_DOM


async def test_disabled_403_products_json_without_challenge_falls_back_to_dom() -> None:
    """A plain CDN 403 on `/products.json` (like CloudFront disabling the JSON feed) must fall back to DOM."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            text="<html><head><title>ERROR: The request could not be satisfied</title></head><body>403 ERROR</body></html>",
        )

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
        )

    assert result.status == DiscoveryStatus.FALLBACK_DOM


async def test_reuses_preferred_cached_variant_only_when_still_available() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "products": [
                    {
                        "id": 100,
                        "title": "First Shirt",
                        "handle": "first-shirt",
                        "variants": [{"id": 1111, "available": True, "price": "35.00"}],
                    },
                    {
                        "id": 200,
                        "title": "Cached Legging",
                        "handle": "cached-legging",
                        "variants": [
                            {"id": 2221, "available": False, "price": "60.00"},
                            {"id": 2222, "available": True, "price": "60.00"},
                        ],
                    },
                ]
            },
        )

    guard = SSRFGuard(dns_resolver=_public_dns)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # 1. Preferred variant 2222 is available -> selected directly
        hit = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
            preferred_handle="cached-legging",
            preferred_variant_id=2222,
        )
        assert hit.product_handle == "cached-legging"
        assert hit.variant_id == 2222

        # 2. Preferred variant 2221 is sold out -> heals to another available variant (2222) on same product
        healed = await find_available_product(
            "https://boutique.example.com",
            ssrf_guard=guard,
            client=client,
            preferred_handle="cached-legging",
            preferred_variant_id=2221,
        )
        assert healed.product_handle == "cached-legging"
        assert healed.variant_id == 2222

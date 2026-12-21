"""Unit tests for strict anti-SSRF protection and Shopify Checkout whitelist."""

from __future__ import annotations

import httpx
import pytest

from app.scanner.ssrf_guard import (
    EMPTY_SHA256,
    SSRFBlockedError,
    SSRFGuard,
    classify_third_party,
    create_playwright_ssrf_route_handler,
    extract_shop_query_param,
    is_bot_challenge,
    is_checkout_url_whitelisted,
    is_cloudflare_bot_challenge,
    is_deprecated_script_tag_url,
    is_ip_blocked,
    is_native_shopify_domain,
    parse_ip_literal,
    verify_playwright_response_peer_ip,
)
from app.scanner.ssrf_proxy import SSRFEgressProxy


async def _public_dns_resolver(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]  # Shopify public edge IP


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com",
        "https://example.com:8080/products.json",
        "https://localhost/admin",
        "https://sub.localhost/test",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/",
        "https://10.0.0.5/",
        "https://172.16.12.4/",
        "https://192.168.1.10/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/",
        "https://[fc00::1]/",
        "https://[fe80::1]/",
        "",
    ],
)
async def test_ssrf_blocks_unsafe_urls_and_private_ips(bad_url: str) -> None:
    guard = SSRFGuard(dns_resolver=_public_dns_resolver)
    with pytest.raises(SSRFBlockedError):
        await guard.validate_url(bad_url)


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
async def test_ssrf_blocks_dns_rebinding_to_private_ips(resolved_ip: str) -> None:
    async def malicious_dns(hostname: str, port: int) -> list[str]:
        return ["23.227.38.65", resolved_ip]

    guard = SSRFGuard(dns_resolver=malicious_dns)
    with pytest.raises(SSRFBlockedError) as exc_info:
        await guard.validate_url("https://rebind-attack.example.com")
    assert exc_info.value.reason == "blocked_ip"


async def test_ssrf_allows_valid_public_https_url() -> None:
    guard = SSRFGuard(dns_resolver=_public_dns_resolver)
    validated = await guard.validate_url("https://Shop.Acme-Brand.com/collections/all")
    assert validated.hostname == "shop.acme-brand.com"
    assert validated.origin == "https://shop.acme-brand.com"
    assert validated.resolved_ips == ("23.227.38.65",)


async def test_ssrf_safe_get_blocks_redirect_to_cloud_metadata() -> None:
    async def resolver(hostname: str, port: int) -> list[str]:
        if hostname == "shop.example.com":
            return ["23.227.38.65"]
        return ["169.254.169.254"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "shop.example.com":
            return httpx.Response(
                302,
                headers={"Location": "https://169.254.169.254/latest/meta-data/"},
            )
        raise AssertionError("Should never connect to metadata IP!")

    guard = SSRFGuard(dns_resolver=resolver)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SSRFBlockedError) as exc_info:
            await guard.safe_get("https://shop.example.com/products.json", client=client)
        assert exc_info.value.reason == "blocked_ip"


@pytest.mark.parametrize(
    ("redirect_target", "expected_reason"),
    [
        ("https://127.0.0.1/admin", "blocked_ip"),
        ("https://169.254.169.254/latest/meta-data/", "blocked_ip"),
        ("https://[::1]/secret", "blocked_ip"),
        ("https://[::ffff:127.0.0.1]/internal", "blocked_ip"),
        ("http://shop.example.com/downgrade", "invalid_scheme"),
        ("file:///etc/passwd", "invalid_scheme"),
        ("https://rebind-internal.example/hook", "blocked_ip"),
    ],
)
async def test_ssrf_safe_get_blocks_every_malicious_redirect_hop(
    redirect_target: str,
    expected_reason: str,
) -> None:
    async def resolver(hostname: str, port: int) -> list[str]:
        if hostname in {"shop.example.com", "cdn.example.com"}:
            return ["23.227.38.65"]
        if hostname == "rebind-internal.example":
            return ["127.0.0.1"]
        return ["169.254.169.254"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "shop.example.com":
            return httpx.Response(302, headers={"Location": "https://cdn.example.com/hop2"})
        if request.url.host == "cdn.example.com":
            return httpx.Response(302, headers={"Location": redirect_target})
        raise AssertionError(f"Should never connect to blocked redirect target {request.url}!")

    guard = SSRFGuard(dns_resolver=resolver)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(SSRFBlockedError) as exc_info:
            await guard.safe_get("https://shop.example.com/start", client=client)
        assert exc_info.value.reason == expected_reason


async def test_playwright_ssrf_route_handler_and_peer_ip_rebinding_guard() -> None:
    async def resolver(hostname: str, port: int) -> list[str]:
        if hostname == "rebind.attacker.example":
            return ["169.254.169.254"]
        return ["23.227.38.65"]

    guard = SSRFGuard(dns_resolver=resolver)
    blocked_events: list[tuple[str, str]] = []
    handler = create_playwright_ssrf_route_handler(
        guard,
        on_blocked=lambda url, reason: blocked_events.append((url, reason)),
    )

    class FakeRequest:
        def __init__(self, url: str) -> None:
            self.url = url

    class FakeRoute:
        def __init__(self, url: str) -> None:
            self.request = FakeRequest(url)
            self.aborted_reason: str | None = None
            self.fell_back: bool = False

        async def abort(self, error_code: str = "failed") -> None:
            self.aborted_reason = error_code

        async def fallback(self) -> None:
            self.fell_back = True

    for unsafe_url in (
        "http://shop.example.com/script.js",
        "file:///etc/passwd",
        "https://127.0.0.1:443/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/local",
        "https://rebind.attacker.example/payload.js",
    ):
        route = FakeRoute(unsafe_url)
        await handler(route)
        assert route.aborted_reason == "blockedbyclient", f"Did not abort {unsafe_url}"
        assert not route.fell_back

    safe_route = FakeRoute("https://shop.example.com/products.json")
    await handler(safe_route)
    assert safe_route.fell_back is True
    assert safe_route.aborted_reason is None

    blank_route = FakeRoute("about:blank")
    await handler(blank_route)
    assert blank_route.fell_back is True

    class FakeResponse:
        def __init__(self, url: str, ip: str) -> None:
            self.url = url
            self._ip = ip

        async def server_addr(self) -> dict[str, object]:
            return {"ipAddress": self._ip, "port": 443}

    peer_blocked: list[tuple[str, str]] = []
    assert (
        await verify_playwright_response_peer_ip(
            FakeResponse("https://ttl0.example.com/", "127.0.0.1"),
            on_blocked=lambda u, r: peer_blocked.append((u, r)),
        )
        is False
    )
    assert len(peer_blocked) == 1
    assert (
        await verify_playwright_response_peer_ip(
            FakeResponse("https://shop.example.com/", "23.227.38.65"),
        )
        is True
    )


@pytest.mark.parametrize(
    ("target_url", "store_domain", "expected"),
    [
        ("https://mybrand.com/checkouts/cn/abc123", "mybrand.com", True),
        ("https://www.mybrand.com/checkouts/cn/abc123", "mybrand.com", True),
        ("https://checkout.mybrand.com/session/1", "mybrand.com", True),
        ("https://fr.checkout.gymshark.com/checkouts/cn/xyz", "fr.gymshark.com", True),
        ("https://evil-tenant.vercel.app/checkouts/cn/xyz", "my-store.vercel.app", False),
        ("https://mybrand.myshopify.com/checkouts/cn/abc", "mybrand.com", True),
        ("https://checkout.shopify.com/123456/checkouts/xyz", "mybrand.com", True),
        ("https://pay.shopify.com/pay/sessions/abc", "mybrand.com", True),
        ("https://shop.app/checkout/789", "mybrand.com", True),
        ("https://pay.shop.app/checkout/789", "mybrand.com", True),
        ("https://extensions.shopifycdn.com/cdn/shopifycloud/web-pixels/worker.js", "mybrand.com", True),
        ("https://checkout.pci.shopifyinc.com/card-fields", "mybrand.com", True),
        ("https://www.paypal.com/checkoutnow?token=EC-123", "mybrand.com", True),
        ("https://pay.paypal.com/button", "mybrand.com", True),
        ("https://pay.google.com/gp/p/ui/pay", "mybrand.com", True),
        ("https://appleid.apple.com/auth/authorize", "mybrand.com", True),
        ("https://js.stripe.com/v3/", "mybrand.com", True),
        ("https://checkout.stripe.com/c/pay/cs_live_123", "mybrand.com", True),
        # Hijacking & spoofing attempts
        ("https://evil-checkout.top/pay", "mybrand.com", False),
        ("https://myshopify.com.evil.top/checkout", "mybrand.com", False),
        ("https://checkout.shopify.com.attacker.top/pay", "mybrand.com", False),
        ("https://shop.app.phishing.xyz/pay", "mybrand.com", False),
        ("https://other-store.com/checkout", "mybrand.com", False),
        ("http://checkout.shopify.com/insecure", "mybrand.com", False),
        ("https://93.184.216.34/checkout", "mybrand.com", False),
    ],
)
def test_checkout_whitelist_enforces_shopify_domains(
    target_url: str, store_domain: str, expected: bool
) -> None:
    allowed, _ = is_checkout_url_whitelisted(target_url, store_domain)
    assert allowed is expected


def test_extract_shop_query_param_detects_script_tags() -> None:
    assert (
        extract_shop_query_param(
            "https://static.klaviyo.com/onsite/js/klaviyo.js?company_id=ABC&shop=acme-demo.myshopify.com"
        )
        == "acme-demo.myshopify.com"
    )
    assert extract_shop_query_param("https://cdn.shopify.com/s/files/theme.js") is None


def test_cloudflare_bot_challenge_detection() -> None:
    assert is_cloudflare_bot_challenge(
        status_code=403,
        headers={"cf-mitigated": "challenge", "cf-ray": "12345-CDG"},
        body_snippet="<html><title>Just a moment...</title></html>",
    )
    assert not is_cloudflare_bot_challenge(
        status_code=200,
        headers={"cf-ray": "12345-CDG"},
        body_snippet="<html><title>Welcome to Acme Store</title></html>",
    )
    assert is_bot_challenge(
        status_code=429,
        headers={},
        body_snippet="Too Many Requests",
    )
    assert is_bot_challenge(
        status_code=403,
        headers={},
        body_snippet="<html><body><h1>Access Denied</h1>Reference #18.abc.def edgesuite.net</body></html>",
    )
    assert is_bot_challenge(
        status_code=403,
        headers={},
        body_snippet='<html><body><div class="h-captcha" data-sitekey="123"></div></body></html>',
    )


def test_is_ip_blocked_distinguishes_public_vs_private() -> None:
    assert is_ip_blocked("23.227.38.65")[0] is False
    assert is_ip_blocked("2606:4700:4700::1111")[0] is False
    assert is_ip_blocked("192.168.1.50")[0] is True


def test_native_shopify_domains_excluded_from_script_tags_and_third_party() -> None:
    assert EMPTY_SHA256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    for native_url in (
        "https://cdn.shopify.com/shopifycloud/trekkie.js?shop=kalos-france.myshopify.com",
        "https://extensions.shopifycdn.com/pixel.js?shop=kalos-france.myshopify.com",
        "https://checkout.pci.shopifyinc.com/build.js?shop=kalos-france.myshopify.com",
        "https://monorail-edge.shopifysvc.com",
    ):
        assert is_native_shopify_domain(native_url) is True
        assert classify_third_party(native_url, "kalos-france.com") is False
        assert is_deprecated_script_tag_url(native_url, "kalos-france.com") == (False, None)

    is_dep, shop = is_deprecated_script_tag_url(
        "https://widget.trustpilot.com/bootstrap/v5/tp.js?shop=kalos-france.myshopify.com",
        "kalos-france.com",
    )
    assert is_dep is True
    assert shop == "kalos-france.myshopify.com"


@pytest.mark.parametrize(
    "bypass_url",
    [
        "https://2130706433/",                  # Decimal 127.0.0.1
        "https://2852039166/latest/meta-data/", # Decimal 169.254.169.254
        "https://0x7f000001/",                  # Hex 127.0.0.1
        "https://0x7f.0x0.0x0.0x1/",            # Dotted hex 127.0.0.1
        "https://0177.0.0.1/",                  # Octal 127.0.0.1
        "https://127.1/",                       # Shortened 127.0.0.1
        "https://169.254.43518/",               # Shortened 169.254.169.254
        "https://100.100.100.200/latest/",      # Alibaba Cloud IMDS
        "https://[fd00:ec2::254]/latest/",      # AWS IPv6 IMDS
        "https://[64:ff9b::127.0.0.1]/",        # NAT64 embedded loopback
        "https://[2002:7f00:0001::]/",          # 6to4 embedded loopback
        "https://[::127.0.0.1]/",               # IPv4-compatible IPv6
        "https://metadata.goog/",               # GCP metadata alias
        "https://127\u30020\u30020\u30021/",    # Fullwidth IDNA dots
        "https://shop.example.com\\@127.0.0.1/",# Backslash authority confusion
        "https://0x5db8d822/",                  # Obfuscated hex public IP (93.184.216.34)
    ],
)
async def test_ssrf_blocks_obscure_ip_and_metadata_bypass_forms(bypass_url: str) -> None:
    guard = SSRFGuard(dns_resolver=_public_dns_resolver)
    with pytest.raises(SSRFBlockedError):
        await guard.validate_url(bypass_url)


def test_parse_ip_literal_normalizes_obscure_forms() -> None:
    assert str(parse_ip_literal("2130706433")) == "127.0.0.1"
    assert str(parse_ip_literal("0x7f000001")) == "127.0.0.1"
    assert str(parse_ip_literal("0177.0.0.1")) == "127.0.0.1"
    assert str(parse_ip_literal("127.1")) == "127.0.0.1"
    assert parse_ip_literal("shop.example.com") is None


async def test_ssrf_egress_proxy_blocks_private_connect_and_plain_http() -> None:
    import asyncio

    async def resolver(hostname: str, port: int) -> list[str]:
        if hostname == "rebind.internal.test":
            return ["169.254.169.254"]
        return ["23.227.38.65"]

    guard = SSRFGuard(dns_resolver=resolver)
    proxy = SSRFEgressProxy(guard)

    async with proxy.running() as server_url:
        port = int(server_url.rsplit(":", 1)[1])
        for raw_req in (
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
            b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n",
            b"CONNECT 0x7f000001:443 HTTP/1.1\r\nHost: 0x7f000001:443\r\n\r\n",
            b"CONNECT rebind.internal.test:443 HTTP/1.1\r\nHost: rebind.internal.test:443\r\n\r\n",
            b"GET http://shop.example.com/ HTTP/1.1\r\nHost: shop.example.com\r\n\r\n",
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(raw_req)
            await writer.drain()
            resp = await asyncio.wait_for(reader.read(512), timeout=3.0)
            writer.close()
            assert b"403 Forbidden" in resp, f"Expected 403 for {raw_req!r}, got {resp!r}"

    assert len(proxy.blocked_targets) == 5

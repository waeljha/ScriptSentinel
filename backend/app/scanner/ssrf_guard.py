"""Strict anti-SSRF guard and official Shopify Checkout whitelist verifier."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolver = Callable[[str, int], Awaitable[list[str]]]

# Explicitly blocked IPv4 & IPv6 networks (defense in depth on top of ipaddress flags)
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-Grade NAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # IPv4 loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / Cloud metadata (AWS/GCP/Azure)
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918 private
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918 private
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved / Broadcast
    ipaddress.ip_network("::/128"),             # IPv6 unspecified
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),           # IPv6 Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),          # IPv6 Link-local
    ipaddress.ip_network("ff00::/8"),           # IPv6 Multicast
    ipaddress.ip_network("2001:db8::/32"),      # IPv6 Documentation
)

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)

SHOPIFY_OFFICIAL_CHECKOUT_EXACT: frozenset[str] = frozenset(
    {
        "checkout.shopify.com",
        "pay.shopify.com",
        "shop.app",
        "shopify.com",
        "shopifycdn.com",
        "shopifyinc.com",
    }
)

SHOPIFY_OFFICIAL_CHECKOUT_SUFFIXES: tuple[str, ...] = (
    ".myshopify.com",
    ".shop.app",
    ".shopify.com",
    ".shopifycdn.com",
    ".shopifyinc.com",
)

# Native payment & wallet providers embedded directly in official Shopify Checkout
SHOPIFY_NATIVE_PAYMENT_EXACT: frozenset[str] = frozenset(
    {
        "pay.google.com",
        "www.paypal.com",
        "paypal.com",
        "appleid.apple.com",
        "js.stripe.com",
        "checkout.stripe.com",
    }
)

SHOPIFY_NATIVE_PAYMENT_SUFFIXES: tuple[str, ...] = (
    ".paypal.com",
)

SHOPIFY_NATIVE_INFRA_EXACT: frozenset[str] = frozenset(
    {
        "cdn.shopify.com",
        "pay.shopify.com",
        "shopify.com",
        "shopifycdn.com",
        "shopifyinc.com",
        "shopifysvc.com",
        "myshopify.com",
        "shop.app",
    }
)

SHOPIFY_NATIVE_INFRA_SUFFIXES: tuple[str, ...] = (
    ".shopify.com",
    ".shopifycdn.com",
    ".shopifyinc.com",
    ".shopifysvc.com",
    ".myshopify.com",
    ".shop.app",
)

# SHA-256 digest of a 0-byte buffer (`b""`) — never treated as a valid script fingerprint
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Multi-part public suffixes (eTLD) for offline registrable root domain (eTLD+1) comparisons
_MULTI_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "net.br",
        "co.nz",
        "org.nz",
        "co.za",
        "com.mx",
        "com.sg",
        "com.hk",
        "co.kr",
        "co.in",
        "net.in",
        "com.tr",
        "com.ar",
        "com.co",
        "com.pl",
    }
)

# Shared multi-tenant hosting domains that must NEVER allow sibling-subdomain matching
_SHARED_MULTITENANT_ROOTS: frozenset[str] = frozenset(
    {
        "myshopify.com",
        "github.io",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "onrender.com",
        "herokuapp.com",
        "web.app",
        "firebaseapp.com",
        "ngrok-free.app",
        "ngrok.io",
        "cloudflarepages.com",
    }
)


def _registrable_root_domain(host: str) -> str:
    """Return the eTLD+1 registrable root domain for a normalized hostname."""
    cleaned = (host or "").strip().lower().rstrip(".")
    if not cleaned:
        return ""
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


class SSRFBlockedError(ValueError):
    """Raised whenever a URL violates ScriptSentinel's strict anti-SSRF rules."""

    def __init__(self, message: str, *, url: str, reason: str) -> None:
        super().__init__(message)
        self.url = url
        self.reason = reason


@dataclass(frozen=True, slots=True)
class ValidatedURL:
    """Validated HTTPS URL alongside its resolved public IP addresses."""

    normalized_url: str
    origin: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


def is_ip_blocked(raw_ip: str) -> tuple[bool, str | None]:
    """Return (True, reason) if an IP address is private, loopback, link-local, or reserved."""
    try:
        ip_obj: IPAddress = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True, f"Invalid IP address: {raw_ip}"

    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped_blocked, mapped_reason = is_ip_blocked(str(ip_obj.ipv4_mapped))
        if mapped_blocked:
            return True, f"IPv4-mapped IPv6 blocked ({mapped_reason})"

    for net in BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"IP {ip_obj} falls within blocked CIDR {net}"

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True, f"IP {ip_obj} is non-public (private/loopback/link-local/reserved)"

    return False, None


async def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname via OS DNS using the active asyncio event loop."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(
        hostname,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip = str(sockaddr[0])
        # Strip IPv6 scope IDs (e.g., fe80::1%eth0)
        if "%" in ip:
            ip = ip.split("%", 1)[0]
        if ip not in ips:
            ips.append(ip)
    return ips


class SSRFGuard:
    """Validates external URLs via HTTPS enforcement and pre-connection DNS resolution."""

    def __init__(
        self,
        *,
        dns_resolver: DNSResolver | None = None,
        dns_timeout_seconds: float = 5.0,
        allowed_ports: frozenset[int] = frozenset({443}),
    ) -> None:
        self._dns_resolver = dns_resolver or default_dns_resolver
        self._dns_timeout_seconds = dns_timeout_seconds
        self._allowed_ports = allowed_ports

    async def validate_url(self, raw_url: str) -> ValidatedURL:
        """Validate scheme, hostname, port, and every resolved IP address."""
        candidate = (raw_url or "").strip()
        if not candidate:
            raise SSRFBlockedError("Empty URL provided.", url=raw_url, reason="empty_url")

        parsed = urlparse(candidate)
        scheme = (parsed.scheme or "").lower()
        if scheme != "https":
            raise SSRFBlockedError(
                f"Only https:// URLs are allowed (got '{scheme or 'missing'}').",
                url=candidate,
                reason="invalid_scheme",
            )

        if parsed.username or parsed.password:
            raise SSRFBlockedError(
                "URLs containing embedded credentials are forbidden.",
                url=candidate,
                reason="embedded_credentials",
            )

        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise SSRFBlockedError(
                "URL must specify a valid hostname.",
                url=candidate,
                reason="missing_hostname",
            )

        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(
            (".localhost", ".local", ".internal")
        ):
            raise SSRFBlockedError(
                f"Hostname '{hostname}' is blocked by SSRF policy.",
                url=candidate,
                reason="blocked_hostname",
            )

        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise SSRFBlockedError(
                f"Malformed port in URL: {exc}",
                url=candidate,
                reason="invalid_port",
            ) from exc

        if port not in self._allowed_ports:
            raise SSRFBlockedError(
                f"Port {port} is not permitted (allowed: {sorted(self._allowed_ports)}).",
                url=candidate,
                reason="blocked_port",
            )

        # If hostname is an IP literal, validate it immediately without DNS lookup
        try:
            ipaddress.ip_address(hostname)
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False

        if is_ip_literal:
            blocked, reason = is_ip_blocked(hostname)
            if blocked:
                raise SSRFBlockedError(
                    reason or f"IP literal '{hostname}' is blocked.",
                    url=candidate,
                    reason="blocked_ip",
                )
            resolved_ips = [hostname]
        else:
            try:
                resolved_ips = await asyncio.wait_for(
                    self._dns_resolver(hostname, port),
                    timeout=self._dns_timeout_seconds,
                )
            except TimeoutError as exc:
                raise SSRFBlockedError(
                    f"DNS resolution timed out for '{hostname}'.",
                    url=candidate,
                    reason="dns_timeout",
                ) from exc
            except OSError as exc:
                raise SSRFBlockedError(
                    f"DNS resolution failed for '{hostname}': {exc}",
                    url=candidate,
                    reason="dns_resolution_failed",
                ) from exc

            if not resolved_ips:
                raise SSRFBlockedError(
                    f"DNS returned no records for '{hostname}'.",
                    url=candidate,
                    reason="dns_empty",
                )

            for ip_str in resolved_ips:
                blocked, reason = is_ip_blocked(ip_str)
                if blocked:
                    raise SSRFBlockedError(
                        f"Host '{hostname}' resolved to blocked IP: {reason}",
                        url=candidate,
                        reason="blocked_ip",
                    )

        netloc = hostname if port == 443 else f"{hostname}:{port}"
        normalized_path = parsed.path or "/"
        normalized_url = urlunparse(
            ("https", netloc, normalized_path, parsed.params, parsed.query, "")
        )
        origin = f"https://{netloc}"

        return ValidatedURL(
            normalized_url=normalized_url,
            origin=origin,
            hostname=hostname,
            port=port,
            resolved_ips=tuple(resolved_ips),
        )

    async def safe_get(
        self,
        url: str,
        *,
        client: httpx.AsyncClient | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        max_redirects: int = 5,
    ) -> httpx.Response:
        """Perform an HTTP GET validating every redirect hop against SSRF rules."""
        owns_client = client is None
        http_client = client or httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            http2=False,
        )

        current_url = url
        try:
            for hop in range(max_redirects + 1):
                validated = await self.validate_url(current_url)
                response = await http_client.get(
                    validated.normalized_url,
                    headers=headers,
                    follow_redirects=False,
                )
                stream = response.extensions.get("network_stream")
                if stream is not None and hasattr(stream, "get_extra_info"):
                    peername = stream.get_extra_info("peername")
                    if isinstance(peername, tuple) and peername:
                        peer_ip = str(peername[0]).split("%", 1)[0]
                        peer_blocked, peer_reason = is_ip_blocked(peer_ip)
                        if peer_blocked:
                            await response.aclose()
                            raise SSRFBlockedError(
                                f"Connected peer IP blocked (DNS rebinding protection): {peer_reason}",
                                url=validated.normalized_url,
                                reason="blocked_ip",
                            )
                if response.is_redirect and "location" in response.headers:
                    if hop == max_redirects:
                        raise SSRFBlockedError(
                            f"Exceeded maximum redirects ({max_redirects}).",
                            url=current_url,
                            reason="too_many_redirects",
                        )
                    location = response.headers["location"]
                    current_url = urljoin(validated.normalized_url, location)
                    continue
                return response
            raise SSRFBlockedError(
                "Redirect loop aborted.",
                url=current_url,
                reason="too_many_redirects",
            )
        finally:
            if owns_client:
                await http_client.aclose()


def _normalize_domain(domain: str) -> str:
    """Normalize a hostname or URL to a lowercase bare domain without trailing dot."""
    raw = (domain or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    return raw.rstrip(".")


def _strip_www(host: str) -> str:
    return host.removeprefix("www.")


def is_checkout_url_whitelisted(target_url: str, store_domain: str) -> tuple[bool, str]:
    """Verify whether a Checkout destination URL belongs to the official Shopify whitelist.

    Allowed destinations (HTTPS only):
      1. The merchant store's own domain (exact match, www variant, or subdomain of custom domain)
      2. ``*.myshopify.com``
      3. Core Shopify checkout & CDN/PCI domains: ``checkout.shopify.com``, ``shop.app``,
         ``*.shop.app``, ``*.shopify.com``, ``*.shopifycdn.com``, ``*.shopifyinc.com``
      4. Native Shopify Checkout integrated payment/wallet providers:
         ``pay.google.com``, ``www.paypal.com``, ``*.paypal.com``,
         ``appleid.apple.com``, ``js.stripe.com``, ``checkout.stripe.com``
    """
    if not target_url:
        return False, "Empty checkout destination URL"

    parsed = urlparse(target_url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        return False, f"Non-HTTPS checkout redirect scheme '{scheme or 'missing'}'"

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Missing hostname in checkout URL"

    # Reject IP literals in checkout redirects
    try:
        ipaddress.ip_address(host)
        return False, f"Checkout redirect targets raw IP address '{host}'"
    except ValueError:
        pass

    # 1. Core Shopify checkout, Shop Pay, PCI & CDN domains
    if host in SHOPIFY_OFFICIAL_CHECKOUT_EXACT:
        return True, f"Official Shopify checkout host ({host})"

    for suffix in SHOPIFY_OFFICIAL_CHECKOUT_SUFFIXES:
        if host.endswith(suffix) and len(host) > len(suffix):
            return True, f"Official Shopify domain ({host})"

    # 2. Native Shopify Checkout payment / wallet providers
    if host in SHOPIFY_NATIVE_PAYMENT_EXACT or any(
        host.endswith(suffix) and len(host) > len(suffix)
        for suffix in SHOPIFY_NATIVE_PAYMENT_SUFFIXES
    ):
        return True, f"Authorized Shopify Checkout payment provider ({host})"

    # 3. Merchant store's own domain (custom domain & its subdomains, e.g. checkout.brand.com)
    norm_store = _normalize_domain(store_domain)
    if norm_store:
        base_store = _strip_www(norm_store)
        base_host = _strip_www(host)

        if base_host == base_store:
            return True, f"Store primary domain ({host})"

        # Allow subdomains of a merchant's custom domain (e.g., checkout.acme-brand.com
        # or fr.checkout.gymshark.com when scanning fr.gymshark.com), while preventing
        # sibling matching on shared multi-tenant suffixes.
        if not base_store.endswith(".myshopify.com") and base_host.endswith(f".{base_store}"):
            return True, f"Subdomain of merchant custom domain ({host})"

        store_root = _registrable_root_domain(base_store)
        host_root = _registrable_root_domain(base_host)
        if (
            store_root
            and store_root == host_root
            and store_root not in _SHARED_MULTITENANT_ROOTS
        ):
            return True, f"Merchant brand root domain ({host})"

    return (
        False,
        (
            f"Unauthorized external checkout redirect to '{host}' "
            f"(outside '{store_domain}', Shopify core domains, and authorized payment providers)"
        ),
    )


def is_native_shopify_domain(host_or_url: str) -> bool:
    """Return True if a hostname or URL belongs to native first-party Shopify infrastructure."""
    host = _normalize_domain(host_or_url)
    if not host:
        return False
    if host in SHOPIFY_NATIVE_INFRA_EXACT:
        return True
    return any(
        host.endswith(suffix) and len(host) > len(suffix)
        for suffix in SHOPIFY_NATIVE_INFRA_SUFFIXES
    )


def extract_shop_query_param(url: str) -> str | None:
    """Return the `shop` query parameter if it references a Shopify store (Script Tag indicator)."""
    from urllib.parse import parse_qs

    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=False)
    for key, values in query.items():
        if key.lower() == "shop" and values:
            val = values[0].strip().lower()
            if val.endswith(".myshopify.com") or "myshopify.com" in val:
                return val
    return None


def classify_third_party(script_url: str, store_domain: str) -> bool:
    """Return True if a script URL is hosted outside the merchant domain and native Shopify domains."""
    host = _normalize_domain(script_url)
    if not host:
        return False

    if is_native_shopify_domain(host):
        return False

    base_store = _strip_www(_normalize_domain(store_domain))
    base_host = _strip_www(host)
    if bool(base_store) and (base_host == base_store or base_host.endswith(f".{base_store}")):
        return False

    store_root = _registrable_root_domain(base_store)
    host_root = _registrable_root_domain(base_host)
    return not (
        bool(store_root)
        and store_root == host_root
        and store_root not in _SHARED_MULTITENANT_ROOTS
    )


def is_deprecated_script_tag_url(script_url: str, store_domain: str) -> tuple[bool, str | None]:
    """Return `(is_deprecated_2027_tag, shop_param)` excluding native Shopify infrastructure."""
    if is_native_shopify_domain(script_url):
        return False, None
    if not classify_third_party(script_url, store_domain):
        return False, None
    shop_param = extract_shop_query_param(script_url)
    return (shop_param is not None), shop_param


def is_bot_challenge(
    *,
    status_code: int | None,
    headers: dict[str, Any] | None = None,
    body_snippet: str = "",
    strict_http_block: bool = False,
) -> bool:
    """Detect Cloudflare Turnstile, Akamai Bot Manager, hCaptcha, DataDome, or HTTP 403/429 WAF blocks.

    When `strict_http_block=True` (used for main-frame storefront/checkout document navigations),
    any HTTP `403` or `429` status is immediately classified as `bot_challenge` so WAF rate-limits
    or geo/IP blocks are never misreported as merchant checkout incidents.
    """
    if status_code == 429:
        return True
    if strict_http_block and status_code in (403, 429):
        return True

    norm_headers = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    if "cf-mitigated" in norm_headers and "challenge" in norm_headers["cf-mitigated"]:
        return True
    if "x-datadome" in norm_headers and status_code in (403, 429):
        return True

    lowered_body = (body_snippet or "").lower()

    # 1. Cloudflare Turnstile / Managed Challenge
    cf_markers = (
        "just a moment...",
        "/cdn-cgi/challenge-platform/",
        "_cf_chl_opt",
        "cf-browser-verification",
        "attention required! | cloudflare",
        "verify you are human",
        "challenges.cloudflare.com/turnstile",
        "cf-turnstile",
    )
    if any(marker in lowered_body for marker in cf_markers) and (
        status_code in (None, 403, 429, 503)
        or "cf-ray" in norm_headers
        or "cloudflare" in lowered_body
        or "turnstile" in lowered_body
    ):
        return True

    # 2. Akamai Bot Manager interstitial / Access Denied challenge
    akamai_markers = (
        "sec-if-cpt-container",
        "ak-challenge",
        "akamai bot manager",
        "powered by akamai",
    )
    if any(marker in lowered_body for marker in akamai_markers):
        return True
    if (
        status_code in (None, 403, 429)
        and "access denied" in lowered_body
        and ("edgesuite.net" in lowered_body or "reference #18." in lowered_body)
    ):
        return True

    # 3. hCaptcha / DataDome / PerimeterX (HUMAN) anti-bot challenge pages
    captcha_interstitial_markers = (
        "https://js.hcaptcha.com/1/api.js",
        'class="h-captcha"',
        "class='h-captcha'",
        "data-hcaptcha-widget-id",
        "geo.captcha-delivery.com",
        "px-captcha",
        "_pxcaptcha",
    )
    return any(marker in lowered_body for marker in captcha_interstitial_markers) and (
        status_code in (None, 403, 429, 503)
        or "<form" not in lowered_body
        or "captcha" in lowered_body
    )


def is_cloudflare_bot_challenge(
    *,
    status_code: int | None,
    headers: dict[str, Any] | None = None,
    body_snippet: str = "",
) -> bool:
    """Backward-compatible alias delegating to comprehensive anti-bot challenge detection."""
    return is_bot_challenge(
        status_code=status_code,
        headers=headers,
        body_snippet=body_snippet,
        strict_http_block=False,
    )


SAFE_BROWSER_PSEUDO_PREFIXES: tuple[str, ...] = ("about:blank", "data:", "blob:")


def create_playwright_ssrf_route_handler(
    ssrf_guard: SSRFGuard,
    *,
    on_blocked: Callable[[str, str], None] | None = None,
) -> Callable[[Any], Awaitable[None]]:
    """Build a `page.route('**/*', ...)` / `context.route('**/*', ...)` anti-SSRF interceptor.

    Blocks non-HTTPS schemes (`http://`, `file://`, `ftp://`, `ws://`) and any hostname or
    redirect hop resolving to a private, loopback, link-local, metadata, or reserved IP.
    """

    async def _handle_route(route: Any) -> None:
        req_url = str(route.request.url or "")
        if req_url.startswith(SAFE_BROWSER_PSEUDO_PREFIXES):
            await route.fallback()
            return

        try:
            await ssrf_guard.validate_url(req_url)
        except SSRFBlockedError as exc:
            if on_blocked is not None:
                on_blocked(req_url, exc.reason)
            await route.abort("blockedbyclient")
            return

        await route.fallback()

    return _handle_route


async def verify_playwright_response_peer_ip(
    response: Any,
    *,
    on_blocked: Callable[[str, str], None] | None = None,
) -> bool:
    """Inspect Chromium's actual connected peer IP (`response.server_addr()`) against DNS rebinding.

    Returns `True` if the connected peer IP is public (or unavailable for cached/data responses),
    or `False` if Chromium connected to a private/loopback/metadata IP after DNS resolution.
    """
    resp_url = str(getattr(response, "url", "") or "")
    if not resp_url or resp_url.startswith(SAFE_BROWSER_PSEUDO_PREFIXES):
        return True

    server_addr_fn = getattr(response, "server_addr", None)
    if not callable(server_addr_fn):
        return True

    try:
        addr_info = await server_addr_fn()
    except Exception:  # noqa: BLE001 — closed page or synthetic response without socket info
        return True

    if not isinstance(addr_info, dict):
        return True

    raw_ip = str(addr_info.get("ipAddress") or "").strip()
    if not raw_ip:
        return True

    # Chromium sometimes wraps IPv6 literals in brackets like "[::1]"
    clean_ip = raw_ip.strip("[]").split("%", 1)[0]
    blocked, reason = is_ip_blocked(clean_ip)
    if blocked:
        if on_blocked is not None:
            on_blocked(resp_url, reason or "blocked_peer_ip")
        return False
    return True

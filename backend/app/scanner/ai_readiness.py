"""HTTP-only storefront signals for AI crawler and structured-data readiness."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urljoin

import httpx

from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard, is_ip_blocked

REQUEST_TIMEOUT_SECONDS = 2.5
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 1_000_000
MOBILE_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)
LLMS_REMEDIATION_HINT = (
    "Add /llms.txt with your store name, canonical URL, product and category summaries, "
    "and key policies so AI crawlers can find authoritative storefront information."
)
BOT_NAMES = ("GPTBot", "OAI-SearchBot", "PerplexityBot", "Google-Extended")
STRUCTURED_TYPES = ("Product", "Offer", "AggregateRating", "BreadcrumbList")


async def _request(
    client: httpx.AsyncClient,
    guard: SSRFGuard,
    url: str,
    *,
    headers: Mapping[str, str],
    pin_ip: bool = False,
) -> tuple[int, bytes, int]:
    """Fetch one resource, validating every redirect and pinning validated public IP."""
    current_url = url
    for hop in range(MAX_REDIRECTS + 1):
        validated = await guard.validate_url(current_url)
        if pin_ip and validated.resolved_ips:
            request = guard._build_pinned_request(
                client,
                "GET",
                validated,
                headers=dict(headers),
                pin_ip=True,
            )
            request.extensions["timeout"] = httpx.Timeout(REQUEST_TIMEOUT_SECONDS).as_dict()
        else:
            request = client.build_request(
                "GET",
                validated.normalized_url,
                headers=headers,
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        started = time.perf_counter()
        response = await client.send(request, stream=True, follow_redirects=False)
        stream = response.extensions.get("network_stream")
        if stream is not None and hasattr(stream, "get_extra_info"):
            peername = stream.get_extra_info("peername")
            if isinstance(peername, tuple) and peername:
                blocked, reason = is_ip_blocked(str(peername[0]).split("%", 1)[0])
                if blocked:
                    await response.aclose()
                    raise SSRFBlockedError(
                        f"Connected peer IP blocked (DNS rebinding protection): {reason}",
                        url=validated.normalized_url,
                        reason="blocked_ip",
                    )

        if response.is_redirect and "location" in response.headers:
            await response.aclose()
            if hop == MAX_REDIRECTS:
                raise SSRFBlockedError(
                    f"Exceeded maximum redirects ({MAX_REDIRECTS}).",
                    url=current_url,
                    reason="too_many_redirects",
                )
            current_url = urljoin(validated.normalized_url, response.headers["location"])
            continue

        ttfb_ms = round((time.perf_counter() - started) * 1000)
        body = bytearray()
        try:
            async for chunk in response.aiter_bytes():
                body.extend(chunk[: MAX_RESPONSE_BYTES - len(body)])
                if len(body) >= MAX_RESPONSE_BYTES:
                    break
        finally:
            await response.aclose()
        return response.status_code, bytes(body), ttfb_ms

    raise SSRFBlockedError("Redirect loop aborted.", url=current_url, reason="too_many_redirects")


def _robots_status(body: bytes, bot_name: str) -> str:
    """Evaluate root-path access for the most specific matching robots.txt group."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    agents: list[str] = []
    rules: list[tuple[str, str]] = []

    def finish_group() -> None:
        nonlocal agents, rules
        if agents:
            groups.append((agents, rules))
        agents, rules = [], []

    for line in body.decode("utf-8", errors="replace").splitlines():
        directive, separator, value = line.partition(":")
        if not separator:
            continue
        directive = directive.strip().lower()
        value = value.strip()
        if directive == "user-agent":
            if rules:
                finish_group()
            agents.append(value.lower())
        elif directive in {"allow", "disallow"} and agents:
            rules.append((directive, value))
    finish_group()

    target = bot_name.lower()
    matching = [
        (len(agent), group_rules)
        for group_agents, group_rules in groups
        for agent in group_agents
        if agent == "*" or target.startswith(agent)
    ]
    if not matching:
        return "unspecified"

    longest = max(length for length, _ in matching)
    selected_rules = [
        rule for length, group_rules in matching if length == longest for rule in group_rules
    ]
    root_rules = [(directive, value) for directive, value in selected_rules if value == "/"]
    if any(directive == "allow" for directive, _ in root_rules):
        return "allowed"
    if any(directive == "disallow" for directive, _ in root_rules):
        return "disallowed"
    return "unspecified"


def _jsonld_types(html: str) -> set[str]:
    found: set[str] = set()
    for raw_json in re.findall(
        r"<script\b[^>]*type=[\"']application/ld\+json[\"'][^>]*>(.*?)</script\s*>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        try:
            value = json.loads(raw_json.strip())
        except json.JSONDecodeError:
            continue
        _collect_types(value, found)
    return found


def _collect_types(value: Any, found: set[str]) -> None:
    if isinstance(value, list):
        for item in value:
            _collect_types(item, found)
    elif isinstance(value, dict):
        raw_types = value.get("@type", [])
        types = raw_types if isinstance(raw_types, list) else [raw_types]
        found.update(item for item in types if isinstance(item, str))
        for item in value.values():
            if isinstance(item, (dict, list)):
                _collect_types(item, found)


def _has_native_dawn_os2_data(html: str, found_types: set[str]) -> bool:
    dawn_theme = bool(
        re.search(
            r"(?:Shopify\.theme|[\"']theme[\"']|data-theme-name\s*=\s*[\"'])"
            r"[^<]{0,160}\bDawn\b",
            html,
            flags=re.IGNORECASE,
        )
    )
    os2_markers = (
        "shopify-section-template--",
        "shopify-section-group-",
        "data-section-id=",
    )
    return bool(found_types) and (dawn_theme or any(marker in html for marker in os2_markers))


async def scan_ai_readiness(
    store_url: str,
    *,
    ssrf_guard: SSRFGuard | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Collect crawler access, Shopify structured-data, and mobile TTFB signals."""
    guard = ssrf_guard or SSRFGuard(dns_timeout_seconds=REQUEST_TIMEOUT_SECONDS)
    owns_client = client is None
    http_client = client or httpx.AsyncClient(
        follow_redirects=False,
        timeout=httpx.Timeout(REQUEST_TIMEOUT_SECONDS),
        http2=False,
    )
    headers = {"User-Agent": MOBILE_USER_AGENT}

    try:
        async with asyncio.timeout(REQUEST_TIMEOUT_SECONDS):
            validated = await guard.validate_url(store_url)
            base_url = f"{validated.origin}/"
            robots, llms, homepage = await asyncio.gather(
                _request(
                    http_client,
                    guard,
                    urljoin(base_url, "robots.txt"),
                    headers=headers,
                    pin_ip=owns_client,
                ),
                _request(
                    http_client,
                    guard,
                    urljoin(base_url, "llms.txt"),
                    headers=headers,
                    pin_ip=owns_client,
                ),
                _request(
                    http_client,
                    guard,
                    base_url,
                    headers=headers,
                    pin_ip=owns_client,
                ),
                return_exceptions=True,
            )
            if isinstance(robots, BaseException):
                raise robots
            if isinstance(llms, BaseException):
                raise llms
            if isinstance(homepage, BaseException):
                raise homepage
    finally:
        if owns_client:
            await http_client.aclose()

    robots_status, robots_body, _ = robots
    llms_status, _, _ = llms
    _, home_body, mobile_ttfb_ms = homepage
    html = home_body.decode("utf-8", errors="replace")
    jsonld_types = _jsonld_types(html)
    return {
        "robots_txt_status": robots_status,
        "robots_bots": {
            bot: _robots_status(robots_body, bot) if robots_status == 200 else "unknown"
            for bot in BOT_NAMES
        },
        "llms_txt_status": llms_status,
        "llms_txt_remediation_hint": None if 200 <= llms_status < 300 else LLMS_REMEDIATION_HINT,
        "structured_data": {
            schema_type: schema_type in jsonld_types for schema_type in STRUCTURED_TYPES
        },
        "dawn_os2_structured_data": _has_native_dawn_os2_data(html, jsonld_types),
        "mobile_ttfb_ms": mobile_ttfb_ms,
    }

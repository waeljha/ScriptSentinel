"""Tests for the HTTP-only AI readiness scan and redirect SSRF protection."""

from __future__ import annotations

import httpx
import pytest

from app.scanner.ai_readiness import LLMS_REMEDIATION_HINT, scan_ai_readiness
from app.scanner.ssrf_guard import SSRFBlockedError, SSRFGuard


async def _public_dns(hostname: str, port: int) -> list[str]:
    return ["23.227.38.65"]


async def test_scans_robots_llms_jsonld_and_mobile_ttfb() -> None:
    html = """
    <script type="application/ld+json">
    {"@context":"https://schema.org","@graph":[
      {"@type":"Product"},{"@type":"Offer"},{"@type":"AggregateRating"},
      {"@type":"BreadcrumbList"}
    ]}
    </script><script>window.Shopify = {"theme": {"name": "Dawn", "id": 887}};</script>
    <body class="shopify-section-template--123"></body>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["user-agent"].startswith("Mozilla/5.0")
        if request.url.path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: GPTBot\nDisallow: /\n"
                "User-agent: OAI-SearchBot\nAllow: /\n"
                "User-agent: *\nDisallow: /\n",
            )
        if request.url.path == "/llms.txt":
            return httpx.Response(404)
        return httpx.Response(200, text=html)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    ) as client:
        result = await scan_ai_readiness(
            "https://boutique.example.com",
            ssrf_guard=SSRFGuard(dns_resolver=_public_dns),
            client=client,
        )

    assert result["robots_txt_status"] == 200
    assert result["robots_bots"] == {
        "GPTBot": "disallowed",
        "OAI-SearchBot": "allowed",
        "PerplexityBot": "disallowed",
        "Google-Extended": "disallowed",
    }
    assert result["llms_txt_status"] == 404
    assert result["llms_txt_remediation_hint"] == LLMS_REMEDIATION_HINT
    assert all(result["structured_data"].values())
    assert result["dawn_os2_structured_data"] is True
    assert isinstance(result["mobile_ttfb_ms"], int)


async def test_rejects_redirect_from_store_to_loopback() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(302, headers={"Location": "https://127.0.0.1/admin"})
        return httpx.Response(200, text="<html></html>")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    ) as client:
        with pytest.raises(SSRFBlockedError, match="blocked"):
            await scan_ai_readiness(
                "https://boutique.example.com",
                ssrf_guard=SSRFGuard(dns_resolver=_public_dns),
                client=client,
            )

    assert "https://127.0.0.1/admin" not in requested_urls

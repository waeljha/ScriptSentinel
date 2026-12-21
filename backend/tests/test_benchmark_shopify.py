"""Unit tests for the Phase 5 read-only Shopify benchmark script."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.scanner.models import CapturedScript, ScanStatus, StoreAuditResult, ViewportProfile
from scripts.benchmark_shopify import (
    load_urls,
    render_json_report,
    render_markdown_report,
    run_benchmark,
)


def test_load_urls_normalizes_and_deduplicates(tmp_path: Path) -> None:
    urls_file = tmp_path / "stores.txt"
    urls_file.write_text(
        "# Comment line\n\nallbirds.com\nhttps://gymshark.com\nALLBIRDS.COM\n",
        encoding="utf-8",
    )

    urls = load_urls(cli_urls=["theoodie.com", "https://gymshark.com"], urls_file=urls_file)
    assert urls == [
        "https://theoodie.com",
        "https://gymshark.com",
        "https://allbirds.com",
    ]


@pytest.mark.asyncio
async def test_run_benchmark_aggregates_statuses_ram_duration_and_script_tags_2027() -> None:
    now = datetime.now(UTC)

    async def _stub_audit(url: str) -> StoreAuditResult:
        if "healthy" in url:
            return StoreAuditResult(
                store_url=url,
                store_domain="healthy.myshopify.com",
                status=ScanStatus.HEALTHY,
                started_at=now,
                finished_at=now,
                duration_ms=4000,
            )
        if "incident" in url:
            return StoreAuditResult(
                store_url=url,
                store_domain="incident.myshopify.com",
                status=ScanStatus.INCIDENT_DETECTED,
                started_at=now,
                finished_at=now,
                duration_ms=8000,
                deprecated_script_tags=[
                    CapturedScript(
                        url="https://cdn.judge.me/assets/installed.js?shop=incident.myshopify.com",
                        canonical_url="https://cdn.judge.me/assets/installed.js",
                        hostname="cdn.judge.me",
                        viewport=ViewportProfile.MOBILE,
                        is_third_party=True,
                        is_script_tag_2027=True,
                        shop_param="incident.myshopify.com",
                        app_name="Judge.me",
                    ),
                    CapturedScript(
                        url="https://cdn.judge.me/assets/widget.js?shop=incident.myshopify.com",
                        canonical_url="https://cdn.judge.me/assets/widget.js",
                        hostname="cdn.judge.me",
                        viewport=ViewportProfile.DESKTOP,
                        is_third_party=True,
                        is_script_tag_2027=True,
                        shop_param="incident.myshopify.com",
                        app_name="Judge.me",
                    ),
                ],
            )
        if "bot" in url:
            return StoreAuditResult(
                store_url=url,
                store_domain="bot.myshopify.com",
                status=ScanStatus.BOT_CHALLENGE,
                started_at=now,
                finished_at=now,
                duration_ms=2000,
            )
        if "password" in url:
            return StoreAuditResult(
                store_url=url,
                store_domain="password.myshopify.com",
                status=ScanStatus.PASSWORD_PROTECTED,
                started_at=now,
                finished_at=now,
                duration_ms=1500,
            )
        raise RuntimeError("simulated network error")

    summary = await run_benchmark(
        [
            "https://healthy.myshopify.com",
            "https://incident.myshopify.com",
            "https://bot.myshopify.com",
            "https://password.myshopify.com",
            "https://broken.myshopify.com",
        ],
        audit_fn=_stub_audit,
        concurrency=2,
    )

    assert summary.total_stores == 5
    assert summary.status_counts == {
        "healthy": 1,
        "incident_detected": 1,
        "bot_challenge": 1,
        "password_protected": 1,
        "error": 1,
    }
    assert summary.status_rates_pct["healthy"] == 20.0
    assert summary.status_rates_pct["error"] == 20.0
    assert summary.total_script_tags_2027_apps == 1
    assert summary.total_script_tags_2027_files == 2
    assert summary.stores_with_script_tags_2027 == 1
    assert summary.peak_rss_mb >= 0.0

    parsed = json.loads(render_json_report(summary))
    assert parsed["total_stores"] == 5
    assert len(parsed["entries"]) == 5

    markdown = render_markdown_report(summary)
    assert "# ScriptSentinel — Real Shopify Benchmark Report" in markdown
    assert "`incident.myshopify.com`" in markdown
    assert "RuntimeError: simulated network error" in markdown

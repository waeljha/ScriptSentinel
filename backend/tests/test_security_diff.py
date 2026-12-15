"""Unit tests for cross-run SHA-256 script mutation and security diffing."""

from __future__ import annotations

from app.scanner.models import CapturedScript, IncidentSeverity, IncidentType, ViewportProfile
from app.services.security_diff import (
    BaselineScriptRecord,
    SecurityDiffEngine,
    canonicalize_script_url,
)


def test_canonicalize_script_url_strips_cache_busters_and_preserves_shop_param() -> None:
    u1 = "https://static.klaviyo.com/onsite/js/klaviyo.js?v=12345&shop=my-brand.myshopify.com&_=999"
    u2 = "https://STATIC.KLAVIYO.COM:443/onsite/js/klaviyo.js?shop=my-brand.myshopify.com&ts=777"
    assert canonicalize_script_url(u1) == canonicalize_script_url(u2)
    assert "shop=my-brand.myshopify.com" in canonicalize_script_url(u1)
    assert "v=" not in canonicalize_script_url(u1)


def test_security_diff_without_baseline_produces_no_mutations() -> None:
    engine = SecurityDiffEngine()
    scripts = [
        CapturedScript(
            url="https://static.klaviyo.com/onsite/js/klaviyo.js?shop=demo.myshopify.com",
            hostname="static.klaviyo.com",
            status_code=200,
            sha256="a" * 64,
            size_bytes=5000,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="demo.myshopify.com",
            app_name="Klaviyo",
            viewport=ViewportProfile.MOBILE,
        )
    ]
    diff = engine.compare(scripts, [])
    assert diff.has_baseline is False
    assert diff.mutations == []
    assert diff.incidents == []


def test_security_diff_detects_known_and_unknown_sha256_mutations() -> None:
    engine = SecurityDiffEngine()
    klaviyo_canonical = canonicalize_script_url(
        "https://static.klaviyo.com/onsite/js/klaviyo.js?shop=demo.myshopify.com"
    )
    unknown_canonical = canonicalize_script_url("https://cdn.unknown-widget.example/inject.js")
    removed_canonical = canonicalize_script_url("https://cdn.old-app.example/old.js")

    baseline = [
        BaselineScriptRecord(
            canonical_url=klaviyo_canonical,
            url=klaviyo_canonical,
            hostname="static.klaviyo.com",
            sha256="1" * 64,
            size_bytes=5000,
            status_code=200,
            is_third_party=True,
            is_script_tag_2027=True,
            is_broken=False,
            app_name="Klaviyo",
        ),
        BaselineScriptRecord(
            canonical_url=unknown_canonical,
            url=unknown_canonical,
            hostname="cdn.unknown-widget.example",
            sha256="2" * 64,
            size_bytes=2000,
            status_code=200,
            is_third_party=True,
            is_script_tag_2027=False,
            is_broken=False,
            app_name=None,
        ),
        BaselineScriptRecord(
            canonical_url=removed_canonical,
            url=removed_canonical,
            hostname="cdn.old-app.example",
            sha256="3" * 64,
            size_bytes=1200,
            status_code=200,
            is_third_party=True,
            is_script_tag_2027=False,
            is_broken=False,
            app_name="Old App",
        ),
    ]

    current = [
        # Klaviyo mutated (small size change, known vendor -> HIGH)
        CapturedScript(
            url="https://static.klaviyo.com/onsite/js/klaviyo.js?shop=demo.myshopify.com&v=2",
            hostname="static.klaviyo.com",
            status_code=200,
            sha256="a" * 64,
            size_bytes=5120,
            is_third_party=True,
            is_script_tag_2027=True,
            shop_param="demo.myshopify.com",
            app_name="Klaviyo",
            viewport=ViewportProfile.MOBILE,
        ),
        # Unknown third-party mutated -> CRITICAL
        CapturedScript(
            url="https://cdn.unknown-widget.example/inject.js?cb=99",
            hostname="cdn.unknown-widget.example",
            status_code=200,
            sha256="b" * 64,
            size_bytes=2400,
            is_third_party=True,
            is_script_tag_2027=False,
            app_name=None,
            viewport=ViewportProfile.DESKTOP,
        ),
        # Newly added third-party script
        CapturedScript(
            url="https://cdn.new-tracker.example/pixel.js",
            hostname="cdn.new-tracker.example",
            status_code=200,
            sha256="c" * 64,
            size_bytes=900,
            is_third_party=True,
            viewport=ViewportProfile.MOBILE,
        ),
    ]

    diff = engine.compare(current, baseline)
    assert diff.has_baseline is True
    assert len(diff.mutations) == 2
    assert len(diff.incidents) == 2
    assert all(i.incident_type == IncidentType.SCRIPT_HASH_MUTATION for i in diff.incidents)

    sev_by_host = {m.hostname: m.severity for m in diff.mutations}
    assert sev_by_host["static.klaviyo.com"] == IncidentSeverity.HIGH
    assert sev_by_host["cdn.unknown-widget.example"] == IncidentSeverity.CRITICAL

    assert len(diff.added_third_party_scripts) == 1
    assert diff.added_third_party_scripts[0].hostname == "cdn.new-tracker.example"
    assert len(diff.removed_third_party_scripts) == 1
    assert diff.removed_third_party_scripts[0].hostname == "cdn.old-app.example"

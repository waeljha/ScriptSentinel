"""Unit tests for Shopify third-party CDN fingerprint matching."""

from __future__ import annotations

from app.scanner.fingerprints import FingerprintMatcher


def test_fingerprints_database_loaded_and_matches_major_apps() -> None:
    matcher = FingerprintMatcher()
    assert matcher.total_apps >= 50

    klaviyo = matcher.match(
        "https://static.klaviyo.com/onsite/js/klaviyo.js?shop=demo.myshopify.com"
    )
    assert klaviyo is not None
    assert klaviyo.app_name == "Klaviyo"
    assert "App Embed" in klaviyo.migration_guidance

    # Subdomain fallback matching
    sub_klaviyo = matcher.match("https://eu-edge.klaviyo.com/v2/tracker.js")
    assert sub_klaviyo is not None
    assert sub_klaviyo.app_name == "Klaviyo"

    # Path prefix matching
    algolia = matcher.match("https://cdn.jsdelivr.net/npm/algoliasearch@4/dist/algoliasearch.umd.js")
    assert algolia is not None
    assert algolia.app_name == "Algolia Search & Discovery"

    # Unknown domain returns None
    assert matcher.match("https://unknown-custom-cdn.example.org/app.js") is None

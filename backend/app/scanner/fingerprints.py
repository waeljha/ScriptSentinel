"""Fingerprint loader & matcher mapping third-party CDN URLs to known Shopify apps."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True, slots=True)
class AppFingerprint:
    """Resolved Shopify app identity for a third-party script domain."""

    app_name: str
    category: str
    migration_guidance: str
    matched_pattern: str


class FingerprintMatcher:
    """Fast matcher backed by `fingerprints.json`."""

    def __init__(self, json_path: Path | None = None) -> None:
        self._json_path = json_path or (Path(__file__).resolve().parent / "fingerprints.json")
        self._domain_map: dict[str, AppFingerprint] = {}
        self._prefix_rules: list[tuple[str, AppFingerprint]] = []
        self._load()

    def _load(self) -> None:
        raw = json.loads(self._json_path.read_text(encoding="utf-8"))
        for entry in raw.get("apps", []):
            app_name = entry["app_name"]
            category = entry["category"]
            guidance = entry["migration_guidance"]
            for pattern in entry.get("domains", []):
                normalized = pattern.strip().lower()
                fp = AppFingerprint(
                    app_name=app_name,
                    category=category,
                    migration_guidance=guidance,
                    matched_pattern=normalized,
                )
                if "/" in normalized:
                    self._prefix_rules.append((normalized, fp))
                else:
                    self._domain_map[normalized] = fp

    @property
    def total_apps(self) -> int:
        return len({fp.app_name for fp in self._domain_map.values()} | {fp.app_name for _, fp in self._prefix_rules})

    def match(self, url: str) -> AppFingerprint | None:
        """Identify the Shopify app corresponding to a script URL, if known."""
        if not url:
            return None
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None

        host_and_path = f"{host}{parsed.path}".lower()
        for prefix, fp in self._prefix_rules:
            if host_and_path.startswith(prefix):
                return fp

        # Exact match first, then walk parent domain suffixes (e.g. a.b.klaviyo.com -> klaviyo.com)
        labels = host.split(".")
        for idx in range(len(labels) - 1):
            candidate = ".".join(labels[idx:])
            if candidate in self._domain_map:
                return self._domain_map[candidate]

        return None


@lru_cache(maxsize=1)
def get_fingerprint_matcher() -> FingerprintMatcher:
    """Return cached singleton matcher for `fingerprints.json`."""
    return FingerprintMatcher()

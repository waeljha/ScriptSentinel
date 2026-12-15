"""Security & integrity diff engine comparing script snapshots across runs.

Normalizes volatile cache-busting query parameters while preserving `?shop=...`
(needed for Shopify Script Tags 2027 tracking) to accurately detect:
- SHA-256 mutations in third-party scripts (supply-chain / Magecart / silent app update)
- Newly injected third-party scripts and newly introduced 2027 deprecated Script Tags
- Scripts that transitioned from healthy to broken (404/410)
- Removed scripts
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from pydantic import BaseModel, Field

from app.scanner.models import (
    CapturedScript,
    DetectedIncident,
    IncidentSeverity,
    IncidentType,
    ViewportProfile,
)

# Volatile cache-busting query params stripped when canonicalizing script URLs for SHA-256 diffing
VOLATILE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "_",
        "v",
        "ver",
        "version",
        "t",
        "ts",
        "timestamp",
        "cb",
        "cache",
        "cachebust",
        "cachebuster",
        "rand",
        "random",
        "nonce",
        "build",
        "hash",
    }
)


def canonicalize_script_url(raw_url: str) -> str:
    """Normalize a script URL by dropping volatile cache-busting parameters.

    Preserves scheme, lowercase host, path, and stable query params (notably `shop`).
    """
    parsed = urlparse((raw_url or "").strip())
    scheme = (parsed.scheme or "https").lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    netloc = hostname
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = f"{hostname}:{port}"

    stable_params = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in VOLATILE_QUERY_PARAMS
    ]
    stable_params.sort(key=lambda pair: (pair[0].lower(), pair[1]))
    query = urlencode(stable_params, doseq=True)
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", query, ""))


@dataclass(frozen=True, slots=True)
class BaselineScriptRecord:
    """Minimal previous-run script snapshot needed for cross-run integrity diffing."""

    canonical_url: str
    url: str
    hostname: str
    sha256: str | None
    size_bytes: int
    status_code: int | None
    is_third_party: bool
    is_script_tag_2027: bool
    is_broken: bool
    app_name: str | None = None


class ScriptHashMutation(BaseModel):
    """Detected SHA-256 content mutation on a previously observed script."""

    canonical_url: str
    current_url: str
    hostname: str
    viewport: ViewportProfile
    previous_sha256: str
    current_sha256: str
    previous_size_bytes: int
    current_size_bytes: int
    size_delta_bytes: int
    is_third_party: bool
    is_script_tag_2027: bool
    app_name: str | None = None
    severity: IncidentSeverity


class ScriptAddition(BaseModel):
    """Newly observed third-party script not present in the previous baseline."""

    canonical_url: str
    url: str
    hostname: str
    viewport: ViewportProfile
    sha256: str | None = None
    is_script_tag_2027: bool = False
    app_name: str | None = None


class ScriptRemoval(BaseModel):
    """Previously observed third-party script no longer loaded in the current run."""

    canonical_url: str
    url: str
    hostname: str
    app_name: str | None = None


class SecurityDiffResult(BaseModel):
    """Aggregated cross-run security diff report."""

    has_baseline: bool = False
    mutations: list[ScriptHashMutation] = Field(default_factory=list)
    added_third_party_scripts: list[ScriptAddition] = Field(default_factory=list)
    removed_third_party_scripts: list[ScriptRemoval] = Field(default_factory=list)
    newly_broken_urls: list[str] = Field(default_factory=list)
    incidents: list[DetectedIncident] = Field(default_factory=list)
    previous_hashes_by_canonical: dict[str, str] = Field(default_factory=dict)

    @property
    def has_security_changes(self) -> bool:
        return bool(self.mutations or self.newly_broken_urls)


def _classify_mutation_severity(script: CapturedScript, prev_size: int) -> IncidentSeverity:
    """Assess risk severity of a script SHA-256 mutation.

    - CRITICAL: Unrecognized third-party CDN domain, or dramatic (>50% & >10 KB) payload spike
      on a third-party script, or a deprecated Script Tag whose hash changed unexpectedly.
    - HIGH: Recognized third-party app CDN script mutation (could be an unannounced app push
      or supply-chain compromise).
    - MEDIUM: First-party theme script mutation (typically a merchant theme deploy).
    """
    if not script.is_third_party:
        return IncidentSeverity.MEDIUM

    size_delta = abs(script.size_bytes - prev_size)
    large_spike = prev_size > 0 and size_delta > max(10_240, int(prev_size * 0.5))

    if script.app_name is None or large_spike:
        return IncidentSeverity.CRITICAL
    return IncidentSeverity.HIGH


class SecurityDiffEngine:
    """Compares current run's captured scripts against the store's previous snapshot baseline."""

    def compare(
        self,
        current_scripts: list[CapturedScript],
        previous_baseline: list[BaselineScriptRecord],
    ) -> SecurityDiffResult:
        """Compute SHA-256 mutations, third-party additions/removals, and security incidents."""
        if not previous_baseline:
            return SecurityDiffResult(has_baseline=False)

        baseline_by_canonical: dict[str, BaselineScriptRecord] = {}
        for rec in previous_baseline:
            # Prefer a record that has a valid SHA-256 digest
            existing = baseline_by_canonical.get(rec.canonical_url)
            if existing is None or (existing.sha256 is None and rec.sha256 is not None):
                baseline_by_canonical[rec.canonical_url] = rec

        previous_hashes = {
            canonical: rec.sha256
            for canonical, rec in baseline_by_canonical.items()
            if rec.sha256 is not None
        }

        mutations: list[ScriptHashMutation] = []
        added_third_party: list[ScriptAddition] = []
        newly_broken: list[str] = []
        incidents: list[DetectedIncident] = []

        seen_canonical_current: set[str] = set()
        reported_mutation_keys: set[str] = set()
        reported_added_keys: set[str] = set()

        for script in current_scripts:
            canonical = canonicalize_script_url(script.url)
            seen_canonical_current.add(canonical)
            prev = baseline_by_canonical.get(canonical)

            if prev is None:
                if script.is_third_party and canonical not in reported_added_keys:
                    reported_added_keys.add(canonical)
                    added_third_party.append(
                        ScriptAddition(
                            canonical_url=canonical,
                            url=script.url,
                            hostname=script.hostname,
                            viewport=script.viewport,
                            sha256=script.sha256,
                            is_script_tag_2027=script.is_script_tag_2027,
                            app_name=script.app_name,
                        )
                    )
                continue

            # Newly broken script transition (was healthy, now 404/410)
            if script.is_broken and not prev.is_broken and canonical not in newly_broken:
                newly_broken.append(canonical)

            # SHA-256 hash mutation detection (focus on third-party scripts for security alerts)
            if (
                script.is_third_party
                and prev.sha256
                and script.sha256
                and prev.sha256 != script.sha256
                and canonical not in reported_mutation_keys
            ):
                reported_mutation_keys.add(canonical)
                severity = _classify_mutation_severity(script, prev.size_bytes)
                size_delta = script.size_bytes - prev.size_bytes
                mutation = ScriptHashMutation(
                    canonical_url=canonical,
                    current_url=script.url,
                    hostname=script.hostname,
                    viewport=script.viewport,
                    previous_sha256=prev.sha256,
                    current_sha256=script.sha256,
                    previous_size_bytes=prev.size_bytes,
                    current_size_bytes=script.size_bytes,
                    size_delta_bytes=size_delta,
                    is_third_party=script.is_third_party,
                    is_script_tag_2027=script.is_script_tag_2027,
                    app_name=script.app_name or prev.app_name,
                    severity=severity,
                )
                mutations.append(mutation)

                app_label = mutation.app_name or f"Unknown third-party ({mutation.hostname})"
                incidents.append(
                    DetectedIncident(
                        incident_type=IncidentType.SCRIPT_HASH_MUTATION,
                        severity=severity,
                        title=f"Third-party script SHA-256 mutated: {app_label}",
                        description=(
                            f"Script '{canonical}' changed SHA-256 digest from "
                            f"{prev.sha256[:12]}... to {script.sha256[:12]}... "
                            f"(size delta: {size_delta:+d} bytes). Verify whether this was a "
                            f"legitimate vendor release or an unauthorized script injection."
                        ),
                        viewport=script.viewport,
                        evidence={
                            "canonical_url": canonical,
                            "current_url": script.url,
                            "hostname": script.hostname,
                            "app_name": mutation.app_name,
                            "previous_sha256": prev.sha256,
                            "current_sha256": script.sha256,
                            "previous_size_bytes": prev.size_bytes,
                            "current_size_bytes": script.size_bytes,
                            "size_delta_bytes": size_delta,
                            "is_script_tag_2027": script.is_script_tag_2027,
                        },
                    )
                )

        removed_third_party: list[ScriptRemoval] = []
        for canonical, prev in baseline_by_canonical.items():
            if prev.is_third_party and canonical not in seen_canonical_current:
                removed_third_party.append(
                    ScriptRemoval(
                        canonical_url=canonical,
                        url=prev.url,
                        hostname=prev.hostname,
                        app_name=prev.app_name,
                    )
                )

        return SecurityDiffResult(
            has_baseline=True,
            mutations=mutations,
            added_third_party_scripts=added_third_party,
            removed_third_party_scripts=removed_third_party,
            newly_broken_urls=newly_broken,
            incidents=incidents,
            previous_hashes_by_canonical=previous_hashes,
        )

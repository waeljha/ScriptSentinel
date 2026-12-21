"""Browser CSP report parser, sanitizer, and stable fingerprinting engine.

Supports:
- Legacy `report-uri` (`application/csp-report`, `application/json`): `{"csp-report": {...}}`
- Reporting API `report-to` (`application/reports+json`, `application/json`):
  `[{"type": "csp-violation", "url": "...", "body": {...}}, ...]`

Security & privacy invariants:
- Strips query parameters, fragments, and userinfo from all URLs before storage.
- Redacts JWTs, bearer tokens, emails, and long secret-like tokens in script samples.
- Never stores `original-policy` (may contain per-request nonces).
- Tolerates malformed payloads and non-CSP report items without raising unhandled exceptions.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_SPECIAL_BLOCKED_TOKENS: dict[str, str] = {
    "inline": "inline",
    "eval": "eval",
    "wasm-eval": "wasm-eval",
    "data": "data:",
    "blob": "blob:",
    "about": "about",
    "filesystem": "filesystem:",
    "self": "self",
    "asset": "asset",
    "trusted-types-sink": "trusted-types-sink",
    "trusted-types-policy": "trusted-types-policy",
}

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_LONG_HEX_RE = re.compile(r"^[0-9a-f]{24,}$", re.IGNORECASE)
_NUMERIC_ID_RE = re.compile(r"^\d+$")

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
_BEARER_RE = re.compile(r"(?i)\b(bearer|token|api[_-]?key|secret)\s*[:=]\s*[^\s,'\";]{6,}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{36,}\b")


@dataclass(slots=True)
class NormalizedCspReport:
    """Internal normalized representation of a single browser CSP violation."""

    fingerprint: str
    grouping_key: str
    effective_directive: str
    violated_directive: str
    blocked_resource: str
    blocked_host: str | None
    disposition: str
    document_host: str | None
    document_path: str | None
    normalized_document_url: str | None
    source_file: str | None
    line_number: int | None
    column_number: int | None
    script_snippet: str | None
    report_format: str


@dataclass(slots=True)
class CspParseOutcome:
    """Result of parsing an incoming CSP collector HTTP payload."""

    reports: list[NormalizedCspReport] = field(default_factory=list)
    malformed_count: int = 0
    ignored_count: int = 0
    truncated_count: int = 0


def _clean_str(value: Any, *, max_len: int = 1024) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_len]


def _clean_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return min(value, 10_000_000)
    if isinstance(value, str) and value.strip().isdigit():
        return min(int(value.strip()), 10_000_000)
    return None


def _normalize_path_segments(path: str, *, collapse_ids: bool = True) -> str:
    if not path:
        return "/"
    normalized = path if path.startswith("/") else f"/{path}"
    if not collapse_ids:
        return normalized[:256]
    parts = []
    for seg in normalized.split("/"):
        if not seg:
            parts.append("")
        elif _UUID_SEGMENT_RE.match(seg):
            parts.append(":uuid")
        elif _LONG_HEX_RE.match(seg):
            parts.append(":hex")
        elif _NUMERIC_ID_RE.match(seg):
            parts.append(":id")
        else:
            parts.append(seg)
    collapsed = "/".join(parts)
    return (collapsed or "/")[:256]


def sanitize_url(raw_url: str, *, collapse_ids: bool = False) -> tuple[str | None, str | None, str | None]:
    """Strip userinfo, query string, and fragment from a URL.

    Returns:
        (normalized_url, hostname, normalized_path)
    """
    cleaned = raw_url.strip()
    if not cleaned:
        return None, None, None

    lower = cleaned.lower()
    for scheme_prefix in ("data:", "blob:", "about:", "javascript:", "filesystem:", "chrome-extension:", "moz-extension:"):
        if lower.startswith(scheme_prefix):
            return scheme_prefix.rstrip(":") + (":" if scheme_prefix.endswith(":") and scheme_prefix != "about:" else ""), None, None

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https", "ws", "wss"} or not host:
        return None, None, None

    port_suffix = ""
    if parsed.port is not None:
        default_port = 443 if scheme in {"https", "wss"} else 80
        if parsed.port != default_port:
            port_suffix = f":{parsed.port}"

    path = _normalize_path_segments(parsed.path or "/", collapse_ids=collapse_ids)
    normalized = f"{scheme}://{host}{port_suffix}{path}"
    return normalized[:512], host[:255], path[:512]


def normalize_blocked_resource(raw_blocked: str, *, effective_directive: str) -> tuple[str, str | None]:
    """Normalize a browser `blocked-uri` / `blockedURL` into a stable, PII-free resource key."""
    cleaned = raw_blocked.strip()
    if not cleaned:
        if effective_directive.startswith(("script-", "style-")):
            return "inline", None
        return "unknown", None

    lower = cleaned.lower()
    if lower in _SPECIAL_BLOCKED_TOKENS:
        return _SPECIAL_BLOCKED_TOKENS[lower], None

    for scheme in ("data:", "blob:", "filesystem:", "chrome-extension:", "moz-extension:", "safari-extension:", "safari-web-extension:"):
        if lower.startswith(scheme):
            return scheme, None
    if lower.startswith("about:"):
        return "about", None

    normalized_url, host, _ = sanitize_url(cleaned, collapse_ids=True)
    if normalized_url:
        return normalized_url, host

    # Fallback: host-only value or opaque token (strip query/fragment defensively)
    opaque = cleaned.split("?", 1)[0].split("#", 1)[0][:256]
    return opaque or "unknown", None


def normalize_directive(raw_effective: str, raw_violated: str) -> tuple[str, str]:
    """Extract canonical lowercase `(effective_directive, violated_directive)`."""
    violated_clean = raw_violated.strip().lower()[:128]
    effective_clean = raw_effective.strip().lower().split(" ", 1)[0][:64]
    if not effective_clean and violated_clean:
        effective_clean = violated_clean.split(" ", 1)[0][:64]
    if not effective_clean:
        effective_clean = "default-src"
    if not violated_clean:
        violated_clean = effective_clean
    return effective_clean, violated_clean


def normalize_disposition(raw_disposition: str) -> str:
    lower = raw_disposition.strip().lower()
    if lower in {"report", "report-only"}:
        return "report"
    return "enforce"


def sanitize_script_snippet(raw_sample: str) -> str | None:
    """Redact potential credentials, tokens, or emails from a CSP `script-sample`."""
    cleaned = " ".join(raw_sample.split())
    if not cleaned:
        return None
    redacted = _JWT_RE.sub("[redacted-jwt]", cleaned)
    redacted = _BEARER_RE.sub(r"\1=[redacted]", redacted)
    redacted = _EMAIL_RE.sub("[redacted-email]", redacted)
    redacted = _LONG_TOKEN_RE.sub("[redacted-token]", redacted)
    return redacted[:160]


def compute_violation_fingerprint(
    *,
    effective_directive: str,
    blocked_resource: str,
    disposition: str,
    document_host: str | None,
) -> tuple[str, str]:
    """Return `(sha256_hex, human_readable_grouping_key)`.

    Grouping rule: `effective_directive | blocked_resource | disposition | document_host`.
    This avoids one row per visitor or per page URL while keeping separate directives,
    blocked resources, enforcement modes, and hosts cleanly isolated.
    """
    host_key = (document_host or "unknown").lower()
    grouping_key = f"{effective_directive} | {blocked_resource} | {disposition} | {host_key}"[:512]
    digest = hashlib.sha256(f"v1|{grouping_key}".encode()).hexdigest()
    return digest, grouping_key


def _normalize_report_body(
    body: dict[str, Any],
    *,
    report_format: str,
    envelope_url: str = "",
) -> NormalizedCspReport | None:
    raw_effective = _clean_str(body.get("effectiveDirective") or body.get("effective-directive"), max_len=128)
    raw_violated = _clean_str(body.get("violatedDirective") or body.get("violated-directive"), max_len=256)
    raw_blocked = _clean_str(body.get("blockedURL") or body.get("blocked-uri"), max_len=2048)
    raw_doc = _clean_str(
        body.get("documentURL") or body.get("document-uri") or envelope_url,
        max_len=2048,
    )
    raw_source = _clean_str(body.get("sourceFile") or body.get("source-file"), max_len=2048)
    raw_disposition = _clean_str(body.get("disposition"), max_len=32)
    raw_sample = _clean_str(body.get("sample") or body.get("script-sample"), max_len=512)

    if not any((raw_effective, raw_violated, raw_blocked, raw_doc)):
        return None

    effective_directive, violated_directive = normalize_directive(raw_effective, raw_violated)
    blocked_resource, blocked_host = normalize_blocked_resource(
        raw_blocked, effective_directive=effective_directive
    )
    disposition = normalize_disposition(raw_disposition)
    norm_doc_url, doc_host, doc_path = sanitize_url(raw_doc, collapse_ids=True)
    norm_source, _, _ = sanitize_url(raw_source, collapse_ids=False)
    line_num = _clean_int(body.get("lineNumber") if "lineNumber" in body else body.get("line-number"))
    col_num = _clean_int(body.get("columnNumber") if "columnNumber" in body else body.get("column-number"))
    snippet = sanitize_script_snippet(raw_sample)

    fingerprint, grouping_key = compute_violation_fingerprint(
        effective_directive=effective_directive,
        blocked_resource=blocked_resource,
        disposition=disposition,
        document_host=doc_host,
    )
    return NormalizedCspReport(
        fingerprint=fingerprint,
        grouping_key=grouping_key,
        effective_directive=effective_directive,
        violated_directive=violated_directive,
        blocked_resource=blocked_resource,
        blocked_host=blocked_host,
        disposition=disposition,
        document_host=doc_host,
        document_path=doc_path,
        normalized_document_url=norm_doc_url,
        source_file=norm_source,
        line_number=line_num,
        column_number=col_num,
        script_snippet=snippet,
        report_format=report_format,
    )


def parse_csp_payload(
    raw_body: bytes,
    *,
    max_reports: int = 50,
) -> CspParseOutcome:
    """Parse raw HTTP bytes from `report-uri` or `report-to` into normalized CSP reports."""
    outcome = CspParseOutcome()
    if not raw_body or not raw_body.strip():
        outcome.malformed_count = 1
        return outcome

    try:
        decoded = raw_body.decode("utf-8", errors="strict")
        payload: Any = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError):
        outcome.malformed_count = 1
        return outcome

    # 1. Reporting API batch: [{"type": "csp-violation", "url": "...", "body": {...}}, ...]
    if isinstance(payload, list):
        items = payload[:max_reports]
        if len(payload) > max_reports:
            outcome.truncated_count = len(payload) - max_reports
        for item in items:
            if not isinstance(item, dict):
                outcome.malformed_count += 1
                continue
            report_type = _clean_str(item.get("type"), max_len=64).lower()
            if report_type and report_type != "csp-violation":
                outcome.ignored_count += 1
                continue
            body = item.get("body")
            if isinstance(body, dict):
                env_url = _clean_str(item.get("url"), max_len=2048)
                normalized = _normalize_report_body(
                    body, report_format="report-to", envelope_url=env_url
                )
            elif "csp-report" in item and isinstance(item["csp-report"], dict):
                normalized = _normalize_report_body(
                    item["csp-report"], report_format="report-uri"
                )
            else:
                outcome.malformed_count += 1
                continue
            if normalized is None:
                outcome.malformed_count += 1
            else:
                outcome.reports.append(normalized)
        return outcome

    # 2. Single JSON object (`report-uri` wrapper, single Reporting API item, or flat report)
    if isinstance(payload, dict):
        if "csp-report" in payload:
            inner = payload["csp-report"]
            if not isinstance(inner, dict):
                outcome.malformed_count = 1
                return outcome
            normalized = _normalize_report_body(inner, report_format="report-uri")
            if normalized is None:
                outcome.malformed_count = 1
            else:
                outcome.reports.append(normalized)
            return outcome

        if "body" in payload and isinstance(payload["body"], dict):
            report_type = _clean_str(payload.get("type"), max_len=64).lower()
            if report_type and report_type != "csp-violation":
                outcome.ignored_count = 1
                return outcome
            env_url = _clean_str(payload.get("url"), max_len=2048)
            normalized = _normalize_report_body(
                payload["body"], report_format="report-to", envelope_url=env_url
            )
            if normalized is None:
                outcome.malformed_count = 1
            else:
                outcome.reports.append(normalized)
            return outcome

        # Direct flat violation payload
        normalized = _normalize_report_body(payload, report_format="report-uri")
        if normalized is None:
            outcome.malformed_count = 1
        else:
            outcome.reports.append(normalized)
        return outcome

    outcome.malformed_count = 1
    return outcome

"""Pydantic v2 data contracts for the ScriptSentinel scanner engine."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.scanner.ssrf_guard import EMPTY_SHA256


def normalize_sha256(digest: str | None, size_bytes: int | None = None) -> str | None:
    """Return `None` for empty strings, 0-byte payloads, or the SHA-256 of an empty buffer."""
    if digest is None:
        return None
    cleaned = digest.strip().lower()
    if not cleaned or cleaned == EMPTY_SHA256:
        return None
    if size_bytes is not None and size_bytes <= 0:
        return None
    return cleaned


class ViewportProfile(StrEnum):
    """Supported synthetic shopper device viewports."""

    MOBILE = "mobile"
    DESKTOP = "desktop"


class ScanStatus(StrEnum):
    """Overall outcome classification of a store audit or viewport run."""

    HEALTHY = "healthy"
    INCIDENT_DETECTED = "incident_detected"
    PASSWORD_PROTECTED = "password_protected"
    BOT_CHALLENGE = "bot_challenge"
    ERROR = "error"


class IncidentSeverity(StrEnum):
    """Severity levels for detected storefront anomalies."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentType(StrEnum):
    """Taxonomy of anomalies detected by ScriptSentinel."""

    CHECKOUT_HIJACKING = "checkout_hijacking"
    SCRIPT_TAG_2027_DEPRECATED = "script_tag_2027_deprecated"
    BROKEN_THIRD_PARTY_SCRIPT = "broken_third_party_script"
    SILENT_JS_ERROR = "silent_js_error"
    DUPLICATE_JQUERY = "duplicate_jquery"
    SCRIPT_HASH_MUTATION = "script_hash_mutation"
    CHECKOUT_FLOW_FAILURE = "checkout_flow_failure"
    VISUAL_REGRESSION = "visual_regression"


class FunnelStepName(StrEnum):
    """Steps in the synthetic Shopify shopper journey."""

    HOME = "home"
    PRODUCT = "product"
    ADD_TO_CART = "add_to_cart"
    CHECKOUT = "checkout"


class CapturedScript(BaseModel):
    """Metadata and cryptographic integrity digest of an observed script resource."""

    url: str
    hostname: str
    status_code: int | None = None
    sha256: str | None = None
    size_bytes: int = 0
    content_type: str | None = None
    is_third_party: bool = False
    is_script_tag_2027: bool = False
    shop_param: str | None = None
    is_broken: bool = False
    app_name: str | None = None
    app_category: str | None = None
    migration_hint: str | None = None
    failure_reason: str | None = None
    viewport: ViewportProfile

    @field_validator("sha256", mode="before")
    @classmethod
    def _reject_empty_buffer_sha256(cls, value: Any) -> str | None:
        if value is None or not isinstance(value, str):
            return None
        return normalize_sha256(value)


class DeprecatedScriptTagApp(BaseModel):
    """Deduplicated third-party application / root domain (eTLD+1) using legacy Script Tags."""

    group_key: str
    app_name: str | None = None
    root_domain: str
    app_category: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    script_urls: list[str] = Field(default_factory=list)
    scripts_count: int = 1
    viewports: list[ViewportProfile] = Field(default_factory=list)
    sha256: str | None = None
    hash_changed: bool = False
    shop_param: str | None = None
    migration_hint: str | None = None


class JSErrorRecord(BaseModel):
    """Uncaught JavaScript runtime exception or severe console error."""

    message: str
    name: str | None = None
    stack: str | None = None
    source: str = "pageerror"
    step: FunnelStepName
    viewport: ViewportProfile
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CheckoutRedirectHop(BaseModel):
    """Single URL hop observed after triggering the Shopify Checkout action."""

    url: str
    hostname: str
    whitelisted: bool
    reason: str
    status_code: int | None = None


class FunnelStepResult(BaseModel):
    """Execution telemetry and screenshot evidence for one funnel step."""

    step: FunnelStepName
    success: bool
    url: str | None = None
    duration_ms: int = 0
    screenshot_path: str | None = None
    error: str | None = None


class CheckoutFlowRecipe(BaseModel):
    """Winning self-healing checkout recipe memorized in `flows` JSONB."""

    product_handle: str | None = None
    variant_id: int | None = None
    atc_strategy: str
    atc_selector: str | None = None
    checkout_strategy: str
    checkout_selector: str | None = None


class DetectedIncident(BaseModel):
    """Structured incident produced by deterministic scanner checks."""

    incident_type: IncidentType
    severity: IncidentSeverity
    title: str
    description: str
    viewport: ViewportProfile | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class ObservedCspHeaders(BaseModel):
    """Sanitized Content-Security-Policy response headers captured from live production traffic."""

    enforce_header: str | None = None
    report_only_header: str | None = None
    reporting_endpoints: str | None = None
    source_url: str | None = None
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ViewportScanResult(BaseModel):
    """Full audit output for a single device viewport (mobile or desktop)."""

    viewport: ViewportProfile
    width: int
    height: int
    status: ScanStatus = ScanStatus.HEALTHY
    store_url: str
    final_checkout_url: str | None = None
    checkout_redirect_chain: list[CheckoutRedirectHop] = Field(default_factory=list)
    checkout_hijack_detected: bool = False
    hijack_target_host: str | None = None
    steps: list[FunnelStepResult] = Field(default_factory=list)
    scripts: list[CapturedScript] = Field(default_factory=list)
    js_errors: list[JSErrorRecord] = Field(default_factory=list)
    jquery_versions: list[str] = Field(default_factory=list)
    duplicate_jquery_detected: bool = False
    incidents: list[DetectedIncident] = Field(default_factory=list)
    video_path: str | None = None
    video_deleted: bool = False
    duration_ms: int = 0
    bot_challenge_detected: bool = False
    password_protected: bool = False
    flow_recipe: CheckoutFlowRecipe | None = None
    observed_csp_headers: ObservedCspHeaders | None = None


class StoreAuditResult(BaseModel):
    """Aggregated multi-viewport audit report for a Shopify store."""

    store_url: str
    store_domain: str
    status: ScanStatus = ScanStatus.HEALTHY
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    duration_ms: int = 0
    product_used_url: str | None = None
    viewport_results: list[ViewportScanResult] = Field(default_factory=list)
    scripts: list[CapturedScript] = Field(default_factory=list)
    deprecated_script_tags: list[CapturedScript] = Field(default_factory=list)
    deprecated_script_tag_apps: list[DeprecatedScriptTagApp] = Field(default_factory=list)
    deprecated_script_tags_files_count: int = 0
    broken_scripts: list[CapturedScript] = Field(default_factory=list)
    js_errors: list[JSErrorRecord] = Field(default_factory=list)
    duplicate_jquery_detected: bool = False
    checkout_hijack_detected: bool = False
    hijack_target_host: str | None = None
    incidents: list[DetectedIncident] = Field(default_factory=list)
    consensus_retested: bool = False
    consensus_confirmed: bool = False
    flow_recipe: CheckoutFlowRecipe | None = None
    observed_csp_headers: ObservedCspHeaders | None = None

"""Pydantic v2 request and response schemas for ScriptSentinel REST API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import IncidentStatus, PlanTier


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
class HealthResponse(BaseModel):
    status: str
    environment: str
    database: str
    timestamp: datetime


# ---------------------------------------------------------------------------
# Tenants
# ---------------------------------------------------------------------------
class TenantCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    email: str = Field(min_length=5, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    plan: PlanTier = PlanTier.FREE
    alert_email: str | None = Field(
        default=None, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    )
    slack_webhook_url: str | None = Field(default=None, max_length=2048)
    turnstile_token: str | None = Field(default=None, max_length=4096)


class TenantResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    api_key_prefix: str
    plan: str
    max_stores: int
    check_interval_minutes: int
    subscription_status: str
    payment_failed_at: datetime | None = None
    grace_period_ends_at: datetime | None = None
    alert_email: str | None = None
    slack_webhook_url: str | None = None
    brand_logo_url: str | None = None
    brand_accent_color: str | None = None
    resend_enabled: bool = False
    is_active: bool
    created_at: datetime


class TenantCreateResponse(TenantResponse):
    """Returned once upon tenant creation with the plaintext API key."""

    api_key: str


# ---------------------------------------------------------------------------
# Public Audit (/api/v1/public/audit & /api/v1/public/audit/{token})
# ---------------------------------------------------------------------------
class PublicAuditCreateRequest(BaseModel):
    store_url: str = Field(min_length=8, max_length=2048)
    turnstile_token: str | None = Field(default=None, max_length=4096)
    device_fingerprint: str | None = Field(default=None, max_length=128)
    gpu_fingerprint: str | None = Field(default=None, max_length=128)
    wait: bool = Field(
        default=False,
        description="Deprecated and ignored on public endpoint (always runs asynchronously).",
    )


class PublicTrialStatusResponse(BaseModel):
    limit: int
    used: bool
    remaining_audits: int
    existing_public_token: str | None = None
    existing_store_domain: str | None = None
    existing_report_url: str | None = None


class PublicAuditCreateResponse(BaseModel):
    run_id: uuid.UUID
    public_token: str
    status: str
    store_url: str
    store_domain: str
    report_url: str
    deduplicated: bool = False
    expires_at: datetime | None = None
    created_at: datetime


class ScriptSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    canonical_url: str
    hostname: str
    viewport: str
    status_code: int | None = None
    sha256: str | None = None
    previous_sha256: str | None = None
    hash_changed: bool = False
    size_bytes: int = 0
    is_third_party: bool = False
    is_script_tag_2027: bool = False
    shop_param: str | None = None
    is_broken: bool = False
    app_name: str | None = None
    app_category: str | None = None
    migration_hint: str | None = None


class DeprecatedScriptTagAppResponse(BaseModel):
    """Deduplicated application / eTLD+1 entry for the March 1, 2027 Script Tags inventory."""

    group_key: str
    app_name: str | None = None
    root_domain: str
    app_category: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    script_urls: list[str] = Field(default_factory=list)
    scripts_count: int = 1
    viewports: list[str] = Field(default_factory=list)
    sha256: str | None = None
    hash_changed: bool = False
    shop_param: str | None = None
    migration_hint: str | None = None


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    run_id: uuid.UUID
    store_id: uuid.UUID | None = None
    incident_type: str
    severity: str
    status: str
    viewport: str | None = None
    title: str
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    ai_summary: str | None = None
    ai_root_cause: str | None = None
    ai_remediation_steps: list[str] = Field(default_factory=list)
    ai_confidence: float | None = None
    ai_provider: str | None = None
    alert_sent_at: datetime | None = None
    resolved_at: datetime | None = None
    created_at: datetime


class IncidentStatusUpdateRequest(BaseModel):
    status: IncidentStatus


AuditProgressStep = Literal[
    "queued",
    "product_discovery",
    "mobile_scan",
    "desktop_scan",
    "analysis",
    "complete",
    "failed",
]

AiBotName = Literal[
    "GPTBot",
    "OAI-SearchBot",
    "PerplexityBot",
    "Google-Extended",
]

AiBotAccessStatus = Literal["allowed", "disallowed", "unspecified", "unknown"]


def _default_robots_bots() -> dict[AiBotName, AiBotAccessStatus]:
    return {
        "GPTBot": "unknown",
        "OAI-SearchBot": "unknown",
        "PerplexityBot": "unknown",
        "Google-Extended": "unknown",
    }


def _default_structured_data() -> dict[str, bool]:
    return {
        "Product": False,
        "Offer": False,
        "AggregateRating": False,
        "BreadcrumbList": False,
    }


class AiReadinessResult(BaseModel):
    """Typed HTTP-only AI crawler & Shopify structured-data readiness result (`ai_readiness.py`)."""

    status: Literal["ok", "unavailable"] = "ok"
    robots_txt_status: int | None = None
    robots_bots: dict[AiBotName, AiBotAccessStatus] = Field(
        default_factory=_default_robots_bots
    )
    llms_txt_status: int | None = None
    llms_txt_remediation_hint: str | None = None
    structured_data: dict[str, bool] = Field(
        default_factory=_default_structured_data
    )
    dawn_os2_structured_data: bool = False
    mobile_ttfb_ms: int | None = None
    error: str | None = None


class PublicAuditPartialResults(BaseModel):
    """Incremental results streamed during public audit execution."""

    ai_readiness: AiReadinessResult | None = None


class PublicAuditReportResponse(BaseModel):
    run_id: uuid.UUID
    public_token: str
    trigger: str
    status: str
    store_url: str
    store_domain: str
    product_used_url: str | None = None
    duration_ms: int = 0

    checkout_hijack_detected: bool = False
    hijack_target_host: str | None = None
    duplicate_jquery_detected: bool = False
    deprecated_script_tags_count: int = 0
    deprecated_script_tags_files_count: int = 0
    broken_scripts_count: int = 0
    js_errors_count: int = 0
    incidents_count: int = 0
    consensus_retested: bool = False
    consensus_confirmed: bool = False

    mobile_ssim_score: float | None = None
    desktop_ssim_score: float | None = None
    visual_anomaly_detected: bool = False

    video_mobile_url: str | None = None
    video_desktop_url: str | None = None
    screenshot_mobile_url: str | None = None
    screenshot_desktop_url: str | None = None
    diff_mobile_url: str | None = None
    diff_desktop_url: str | None = None

    deprecated_script_tags: list[ScriptSnapshotResponse] = Field(default_factory=list)
    deprecated_script_tag_apps: list[DeprecatedScriptTagAppResponse] = Field(default_factory=list)
    broken_scripts: list[ScriptSnapshotResponse] = Field(default_factory=list)
    scripts: list[ScriptSnapshotResponse] = Field(default_factory=list)
    incidents: list[IncidentResponse] = Field(default_factory=list)
    ai_diagnosis: dict[str, Any] | None = None
    ai_readiness: AiReadinessResult | None = None
    report_payload: dict[str, Any] = Field(default_factory=dict)
    partial_results: PublicAuditPartialResults = Field(
        default_factory=PublicAuditPartialResults
    )
    progress_step: AuditProgressStep = "complete"
    progress_percent: int = 100
    error_message: str | None = None

    expires_at: datetime | None = None
    started_at: datetime
    finished_at: datetime | None = None
    created_at: datetime


class SignedArtifactUrlResponse(BaseModel):
    artifact_kind: str
    url: str
    expires_in: int


# ---------------------------------------------------------------------------
# Stores CRUD (/api/v1/stores)
# ---------------------------------------------------------------------------
class StoreCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=8, max_length=2048)
    check_interval_minutes: int | None = Field(default=None, ge=15, le=1440)
    alert_email: str | None = Field(
        default=None, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    )
    slack_webhook_url: str | None = Field(default=None, max_length=2048)


class StoreUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, min_length=8, max_length=2048)
    is_active: bool | None = None
    check_interval_minutes: int | None = Field(default=None, ge=15, le=1440)
    alert_email: str | None = Field(
        default=None, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    )
    slack_webhook_url: str | None = Field(default=None, max_length=2048)


class RunSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    store_id: uuid.UUID | None = None
    public_token: str
    trigger: str
    status: str
    store_url: str
    store_domain: str
    duration_ms: int
    checkout_hijack_detected: bool
    duplicate_jquery_detected: bool
    deprecated_script_tags_count: int
    broken_scripts_count: int
    js_errors_count: int
    incidents_count: int
    mobile_ssim_score: float | None = None
    desktop_ssim_score: float | None = None
    visual_anomaly_detected: bool
    has_video_mobile: bool = False
    has_video_desktop: bool = False
    started_at: datetime
    finished_at: datetime | None = None
    created_at: datetime


class StoreResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    url: str
    domain: str
    is_active: bool
    check_interval_minutes: int
    alert_email: str | None = None
    slack_webhook_url: str | None = None
    last_status: str | None = None
    last_checked_at: datetime | None = None
    last_healthy_at: datetime | None = None
    open_incidents_count: int = 0
    latest_run: RunSummaryResponse | None = None
    created_at: datetime
    updated_at: datetime


class StoreListResponse(BaseModel):
    items: list[StoreResponse]
    total: int


class StoreAuditTriggerRequest(BaseModel):
    wait: bool = Field(default=False)


# ---------------------------------------------------------------------------
# Stripe Billing (/api/v1/billing)
# ---------------------------------------------------------------------------
class BillingCheckoutRequest(BaseModel):
    plan: PlanTier
    success_url: str | None = Field(default=None, max_length=2048)
    cancel_url: str | None = Field(default=None, max_length=2048)


class BillingCheckoutResponse(BaseModel):
    session_id: str
    checkout_url: str
    customer_id: str


class BillingPortalRequest(BaseModel):
    return_url: str | None = Field(default=None, max_length=2048)


class BillingPortalResponse(BaseModel):
    portal_url: str
    customer_id: str


class BillingSubscriptionStatusResponse(BaseModel):
    tenant_id: uuid.UUID
    plan: str
    subscription_status: str
    max_stores: int
    active_stores: int
    total_stores: int
    check_interval_minutes: int
    monthly_runs_used: int = 0
    monthly_runs_limit: int | None = None
    video_retention_days: int = 7
    payment_failed_at: datetime | None = None
    grace_period_ends_at: datetime | None = None
    in_grace_period: bool = False
    grace_period_expired: bool = False
    stripe_customer_id: str | None = None
    stripe_subscription_id: str | None = None


class BillingWebhookResponse(BaseModel):
    received: bool
    event_id: str
    event_type: str
    handled: bool
    duplicate: bool = False


# ---------------------------------------------------------------------------
# Cookie-Session Auth & Scoped API Keys (Phase 2)
# ---------------------------------------------------------------------------
from app.api.auth_schemas import (  # noqa: F401
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyResponse,
    ApiKeyScopeLiteral,
    AuthLoginRequest,
    AuthLogoutResponse,
    AuthMagicLinkRequest,
    AuthMagicLinkResponse,
    AuthMagicLinkVerifyRequest,
    AuthRegisterRequest,
    TeamInviteRoleLiteral,
    TeamMemberInviteRequest,
    TeamMemberInviteResponse,
    TeamMemberUpdateRequest,
    TenantBrandingUpdateRequest,
    UserProfileResponse,
    UserRoleLiteral,
)


class AuthSessionResponse(BaseModel):
    """Confirmed authenticated session returned by /auth/register, /auth/login, /auth/me."""

    authenticated: bool = True
    user: UserProfileResponse | None = None
    tenant: TenantResponse

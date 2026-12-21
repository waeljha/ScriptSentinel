"""SQLAlchemy 2.x async ORM models for ScriptSentinel.

Tables:
- tenants: B2B merchant/agency accounts, API keys, plan quotas, Stripe customer references
- stores: Monitored storefronts/projects with SSIM visual baselines, check intervals, and CSP collector config
- runs: Public and scheduled audit executions with telemetry, S3 artifact keys, and AI diagnosis
- script_snapshots: Per-run observed script inventory with SHA-256 digests and 2027 deprecation flags
- incidents: Confirmed anomalies with evidence JSONB and structured AI/deterministic remediation
- flows: Self-healing winning checkout recipes persisted in JSONB per store domain
- csp_violation_groups / csp_observed_pages / alert_destinations / github_integrations (in csp_models.py)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, JSONBType


def _utcnow() -> datetime:
    return datetime.now(UTC)


class PlanTier(StrEnum):
    """Subscription tiers governing store limits and monitoring cadence."""

    FREE = "free"
    STARTER = "starter"
    PROFESSIONAL = "professional"
    AGENCY = "agency"


PLAN_LIMITS: dict[PlanTier, tuple[int, int]] = {
    # (max_stores, min_check_interval_minutes)
    PlanTier.FREE: (1, 360),
    PlanTier.STARTER: (1, 360),       # 39 EUR/mo HT — every 6h
    PlanTier.PROFESSIONAL: (5, 60),   # 89 EUR/mo HT — every 1h
    PlanTier.AGENCY: (10, 15),        # 229 EUR/mo HT — 10 stores, 1h default / 15m priority
}

PLAN_DEFAULT_INTERVAL_MINUTES: dict[PlanTier, int] = {
    # Default cadence applied to newly added or upgraded stores
    PlanTier.FREE: 360,
    PlanTier.STARTER: 360,
    PlanTier.PROFESSIONAL: 60,
    PlanTier.AGENCY: 60,
}

PLAN_MONTHLY_RUNS: dict[PlanTier, int] = {
    # Single dual-viewport journey per run; aligned with CX33 capacity & docs/API_CONTRACT.md
    PlanTier.FREE: 20,
    PlanTier.STARTER: 150,
    PlanTier.PROFESSIONAL: 4000,
    PlanTier.AGENCY: 10000,
}

PLAN_VIDEO_RETENTION_DAYS: dict[PlanTier, int] = {
    PlanTier.FREE: 7,
    PlanTier.STARTER: 14,
    PlanTier.PROFESSIONAL: 30,
    PlanTier.AGENCY: 90,
}


class SubscriptionStatus(StrEnum):
    """Billing lifecycle status mirrored from Stripe webhooks."""

    INACTIVE = "inactive"
    TRIALING = "trialing"
    ACTIVE = "active"
    PAST_DUE = "past_due"
    CANCELED = "canceled"


class RunTrigger(StrEnum):
    """Origin of an audit run."""

    PUBLIC_AUDIT = "public_audit"
    MANUAL = "manual"
    SCHEDULED = "scheduled"


class IncidentStatus(StrEnum):
    """Lifecycle status of an incident."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class Tenant(Base):
    """Merchant or e-commerce agency account."""

    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True, index=True)
    api_key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    api_key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)

    plan: Mapped[str] = mapped_column(String(32), nullable=False, default=PlanTier.FREE.value)
    max_stores: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    check_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=360)

    stripe_customer_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, unique=True, index=True
    )
    stripe_subscription_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, unique=True
    )
    subscription_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=SubscriptionStatus.INACTIVE.value
    )
    payment_failed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    grace_period_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    welcome_email_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    alert_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    slack_webhook_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    brand_logo_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    brand_accent_color: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    stores: Mapped[list[Store]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan", passive_deletes=True
    )
    runs: Mapped[list[AuditRun]] = relationship(back_populates="tenant")
    incidents: Mapped[list[Incident]] = relationship(back_populates="tenant")


class Store(Base):
    """Monitored web application / storefront project belonging to a tenant."""

    __tablename__ = "stores"
    __table_args__ = (
        UniqueConstraint("tenant_id", "domain", name="uq_stores_tenant_domain"),
        Index("ix_stores_active_checked", "is_active", "last_checked_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    check_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=360)

    alert_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    slack_webhook_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)

    csp_ingest_token_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, index=True
    )
    csp_ingest_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    csp_alert_threshold: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    csp_alert_cooldown_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=60, server_default="60"
    )
    csp_last_report_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    csp_total_reports_received: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    observed_csp_header: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_csp_report_only_header: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_reporting_endpoints: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_csp_captured_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    baseline_mobile_screenshot_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    baseline_desktop_screenshot_key: Mapped[str | None] = mapped_column(String(512), nullable=True)

    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_healthy_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    tenant: Mapped[Tenant] = relationship(back_populates="stores")
    runs: Mapped[list[AuditRun]] = relationship(
        back_populates="store", cascade="all, delete-orphan", passive_deletes=True
    )
    script_snapshots: Mapped[list[ScriptSnapshot]] = relationship(
        back_populates="store", cascade="all, delete-orphan", passive_deletes=True
    )
    incidents: Mapped[list[Incident]] = relationship(
        back_populates="store", cascade="all, delete-orphan", passive_deletes=True
    )
    flows: Mapped[list[CheckoutFlow]] = relationship(
        back_populates="store", cascade="all, delete-orphan", passive_deletes=True
    )


class AuditRun(Base):
    """Single public, manual, or scheduled synthetic monitoring audit execution."""

    __tablename__ = "runs"
    __table_args__ = (
        Index("ix_runs_store_created", "store_id", "created_at"),
        Index("ix_runs_domain_created", "store_domain", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    public_token: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    trigger: Mapped[str] = mapped_column(
        String(32), nullable=False, default=RunTrigger.PUBLIC_AUDIT.value
    )
    store_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    store_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)

    product_used_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    checkout_hijack_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    duplicate_jquery_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    deprecated_script_tags_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    broken_scripts_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    js_errors_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incidents_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    consensus_retested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consensus_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    mobile_ssim_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    desktop_ssim_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    visual_anomaly_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    video_mobile_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    video_desktop_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    screenshot_mobile_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    screenshot_desktop_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    diff_mobile_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    diff_desktop_key: Mapped[str | None] = mapped_column(String(512), nullable=True)

    report_payload: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    partial_results: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    progress_step: Mapped[str] = mapped_column(
        String(48), nullable=False, default="queued", server_default="queued"
    )
    progress_percent: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    ai_diagnosis: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    ai_readiness_json: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    store: Mapped[Store | None] = relationship(back_populates="runs")
    tenant: Mapped[Tenant | None] = relationship(back_populates="runs")
    script_snapshots: Mapped[list[ScriptSnapshot]] = relationship(
        back_populates="run", cascade="all, delete-orphan", passive_deletes=True
    )
    incidents: Mapped[list[Incident]] = relationship(
        back_populates="run", cascade="all, delete-orphan", passive_deletes=True
    )


class ScriptSnapshot(Base):
    """Captured script metadata and SHA-256 integrity hash for a specific run."""

    __tablename__ = "script_snapshots"
    __table_args__ = (
        Index("ix_script_snapshots_store_canonical", "store_id", "canonical_url"),
        Index("ix_script_snapshots_run_2027", "run_id", "is_script_tag_2027"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    store_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    url: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_url: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    viewport: Mapped[str] = mapped_column(String(16), nullable=False)

    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    previous_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hash_changed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)

    is_third_party: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_script_tag_2027: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    shop_param: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_broken: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    app_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    app_category: Mapped[str | None] = mapped_column(String(120), nullable=True)
    migration_hint: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    run: Mapped[AuditRun] = relationship(back_populates="script_snapshots")
    store: Mapped[Store | None] = relationship(back_populates="script_snapshots")


class Incident(Base):
    """Confirmed storefront incident persisted after scanner & diff evaluation."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_store_status", "store_id", "status"),
        Index("ix_incidents_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    store_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    incident_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=IncidentStatus.OPEN.value, index=True
    )
    viewport: Mapped[str | None] = mapped_column(String(16), nullable=True)

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)

    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_remediation_steps: Mapped[list[str]] = mapped_column(JSONBType, nullable=False, default=list)
    ai_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_provider: Mapped[str | None] = mapped_column(String(120), nullable=True)

    alert_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    run: Mapped[AuditRun] = relationship(back_populates="incidents")
    store: Mapped[Store | None] = relationship(back_populates="incidents")
    tenant: Mapped[Tenant | None] = relationship(back_populates="incidents")


class CheckoutFlow(Base):
    """Self-healing checkout recipe memorized in JSONB per Shopify store domain."""

    __tablename__ = "flows"
    __table_args__ = (
        UniqueConstraint("store_domain", name="uq_flows_store_domain"),
        Index("ix_flows_domain_valid", "store_domain", "is_valid"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    store_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    recipe: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    is_valid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    last_succeeded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_failed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    store: Mapped[Store | None] = relationship(back_populates="flows")


class StripeWebhookEvent(Base):
    """Idempotency ledger for processed Stripe webhook event IDs."""

    __tablename__ = "stripe_webhook_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class PublicAuditTrial(Base):
    """Persistent anti-abuse ledger enforcing 1 free demo audit per IP/GPU/device/cookie."""

    __tablename__ = "public_audit_trials"
    __table_args__ = (
        Index("ix_public_audit_trials_ip_hash", "ip_hash"),
        Index("ix_public_audit_trials_fp_hash", "fingerprint_hash"),
        Index("ix_public_audit_trials_gpu_hash", "gpu_hash"),
        Index("ix_public_audit_trials_cookie_hash", "cookie_token_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    public_token: Mapped[str] = mapped_column(String(64), nullable=False)
    store_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    gpu_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cookie_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


from app.db.auth_models import (  # noqa: F401
    ApiKey,
    ApiKeyScope,
    User,
    UserRole,
    UserSession,
)
from app.db.csp_models import (  # noqa: F401
    AlertChannelType,
    AlertDestination,
    CspObservedPage,
    CspTriageStatus,
    CspViolationGroup,
    GitHubIntegration,
)

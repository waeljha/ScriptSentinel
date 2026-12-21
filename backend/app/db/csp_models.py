"""SQLAlchemy 2.x ORM models for CSP monitoring, team alert destinations, and GitHub PR checks."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONBType


def _utcnow() -> datetime:
    return datetime.now(UTC)


class CspTriageStatus(StrEnum):
    """Triage lifecycle status of a grouped CSP violation."""

    NEW = "new"
    INVESTIGATING = "investigating"
    EXPECTED = "expected"
    RESOLVED = "resolved"
    IGNORED = "ignored"


class AlertChannelType(StrEnum):
    """Supported team alert destination channels."""

    SLACK = "slack"
    TEAMS = "teams"
    WEBHOOK = "webhook"


class CspViolationGroup(Base):
    """Normalized, deduplicated CSP violation group scoped strictly to a project (`Store`)."""

    __tablename__ = "csp_violation_groups"
    __table_args__ = (
        UniqueConstraint("store_id", "fingerprint", name="uq_csp_group_store_fingerprint"),
        Index("ix_csp_groups_store_status_last", "store_id", "status", "last_seen_at"),
        Index("ix_csp_groups_store_directive", "store_id", "effective_directive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    grouping_key: Mapped[str] = mapped_column(String(512), nullable=False)
    effective_directive: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    violated_directive: Mapped[str] = mapped_column(String(128), nullable=False)
    blocked_resource: Mapped[str] = mapped_column(String(512), nullable=False)
    blocked_host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    disposition: Mapped[str] = mapped_column(String(16), nullable=False, default="enforce")

    document_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sample_document_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sample_source_file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sample_line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sample_column_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sample_script_snippet: Mapped[str | None] = mapped_column(String(200), nullable=True)
    sample_report_format: Mapped[str] = mapped_column(
        String(32), nullable=False, default="report-uri"
    )

    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=CspTriageStatus.NEW.value, index=True
    )
    triage_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    occurrences_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    last_alerted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_alerted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_alert_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class CspObservedPage(Base):
    """Distinct normalized URLs/paths observed via CSP reports or synthetic scans."""

    __tablename__ = "csp_observed_pages"
    __table_args__ = (
        UniqueConstraint("store_id", "normalized_url", name="uq_csp_observed_page_store_url"),
        Index("ix_csp_observed_pages_store_last", "store_id", "last_seen_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    normalized_url: Mapped[str] = mapped_column(String(512), nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="csp_report")
    violation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class AlertDestination(Base):
    """Per-project team alert channel (Slack, Microsoft Teams, or Generic HMAC Webhook)."""

    __tablename__ = "alert_destinations"
    __table_args__ = (
        Index("ix_alert_destinations_store_channel", "store_id", "channel", "is_enabled"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_url_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    target_host: Mapped[str] = mapped_column(String(255), nullable=False)
    target_hint: Mapped[str] = mapped_column(String(120), nullable=False)
    signing_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)

    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    min_occurrences: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    cooldown_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60)

    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class GitHubIntegration(Base):
    """Per-project GitHub repository configuration for CSP pull request checks."""

    __tablename__ = "github_integrations"
    __table_args__ = (
        UniqueConstraint("store_id", name="uq_github_integration_store"),
        Index("ix_github_integrations_repo", "repository"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    store_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("stores.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(120), nullable=False, default="main")
    monitored_paths: Mapped[list[str]] = mapped_column(JSONBType, nullable=False, default=list)
    webhook_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    last_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_pr_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_pr_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

"""Add CSP monitoring, observed pages, team alert destinations, and GitHub PR integration tables.

Revision ID: 0007_csp_monitoring_and_alerts
Revises: 0006_public_audit_trials
Create Date: 2026-12-21 00:30:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op
from app.db.base import JSONBType

revision: str = "0007_csp_monitoring_and_alerts"
down_revision: str | None = "0006_public_audit_trials"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Extend stores with CSP collector & alerting columns
    with op.batch_alter_table("stores") as batch_op:
        batch_op.add_column(sa.Column("csp_ingest_token_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("csp_ingest_token_encrypted", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("csp_alert_threshold", sa.Integer(), nullable=False, server_default="1")
        )
        batch_op.add_column(
            sa.Column(
                "csp_alert_cooldown_minutes", sa.Integer(), nullable=False, server_default="60"
            )
        )
        batch_op.add_column(
            sa.Column("csp_last_report_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "csp_total_reports_received", sa.Integer(), nullable=False, server_default="0"
            )
        )
        batch_op.create_index(
            "ix_stores_csp_ingest_token_hash", ["csp_ingest_token_hash"], unique=True
        )

    # 2. csp_violation_groups
    op.create_table(
        "csp_violation_groups",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "store_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("stores.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("grouping_key", sa.String(length=512), nullable=False),
        sa.Column("effective_directive", sa.String(length=64), nullable=False),
        sa.Column("violated_directive", sa.String(length=128), nullable=False),
        sa.Column("blocked_resource", sa.String(length=512), nullable=False),
        sa.Column("blocked_host", sa.String(length=255), nullable=True),
        sa.Column("disposition", sa.String(length=16), nullable=False, server_default="enforce"),
        sa.Column("document_host", sa.String(length=255), nullable=True),
        sa.Column("sample_document_path", sa.String(length=512), nullable=True),
        sa.Column("sample_source_file", sa.String(length=512), nullable=True),
        sa.Column("sample_line_number", sa.Integer(), nullable=True),
        sa.Column("sample_column_number", sa.Integer(), nullable=True),
        sa.Column("sample_script_snippet", sa.String(length=200), nullable=True),
        sa.Column(
            "sample_report_format", sa.String(length=32), nullable=False, server_default="report-uri"
        ),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="new"),
        sa.Column("triage_notes", sa.Text(), nullable=True),
        sa.Column("occurrences_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_alerted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_alerted_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_alert_reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("store_id", "fingerprint", name="uq_csp_group_store_fingerprint"),
    )
    op.create_index("ix_csp_violation_groups_store_id", "csp_violation_groups", ["store_id"])
    op.create_index("ix_csp_violation_groups_tenant_id", "csp_violation_groups", ["tenant_id"])
    op.create_index(
        "ix_csp_groups_store_status_last",
        "csp_violation_groups",
        ["store_id", "status", "last_seen_at"],
    )
    op.create_index(
        "ix_csp_groups_store_directive",
        "csp_violation_groups",
        ["store_id", "effective_directive"],
    )

    # 3. csp_observed_pages
    op.create_table(
        "csp_observed_pages",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "store_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("stores.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("normalized_url", sa.String(length=512), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="csp_report"),
        sa.Column("violation_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("store_id", "normalized_url", name="uq_csp_observed_page_store_url"),
    )
    op.create_index("ix_csp_observed_pages_store_id", "csp_observed_pages", ["store_id"])
    op.create_index(
        "ix_csp_observed_pages_store_last", "csp_observed_pages", ["store_id", "last_seen_at"]
    )

    # 4. alert_destinations
    op.create_table(
        "alert_destinations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "store_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("stores.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("channel", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("target_url_encrypted", sa.Text(), nullable=False),
        sa.Column("target_host", sa.String(length=255), nullable=False),
        sa.Column("target_hint", sa.String(length=120), nullable=False),
        sa.Column("signing_secret_encrypted", sa.Text(), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("min_occurrences", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("cooldown_minutes", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=32), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("last_reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alert_destinations_store_id", "alert_destinations", ["store_id"])
    op.create_index(
        "ix_alert_destinations_store_channel",
        "alert_destinations",
        ["store_id", "channel", "is_enabled"],
    )

    # 5. github_integrations
    op.create_table(
        "github_integrations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "store_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("stores.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("default_branch", sa.String(length=120), nullable=False, server_default="main"),
        sa.Column("monitored_paths", JSONBType, nullable=False),
        sa.Column("webhook_secret_encrypted", sa.Text(), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_pr_number", sa.Integer(), nullable=True),
        sa.Column("last_pr_status", sa.String(length=32), nullable=True),
        sa.Column("last_pr_summary", sa.Text(), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("store_id", name="uq_github_integration_store"),
    )
    op.create_index("ix_github_integrations_store_id", "github_integrations", ["store_id"])
    op.create_index("ix_github_integrations_repo", "github_integrations", ["repository"])


def downgrade() -> None:
    op.drop_index("ix_github_integrations_repo", table_name="github_integrations")
    op.drop_index("ix_github_integrations_store_id", table_name="github_integrations")
    op.drop_table("github_integrations")

    op.drop_index("ix_alert_destinations_store_channel", table_name="alert_destinations")
    op.drop_index("ix_alert_destinations_store_id", table_name="alert_destinations")
    op.drop_table("alert_destinations")

    op.drop_index("ix_csp_observed_pages_store_last", table_name="csp_observed_pages")
    op.drop_index("ix_csp_observed_pages_store_id", table_name="csp_observed_pages")
    op.drop_table("csp_observed_pages")

    op.drop_index("ix_csp_groups_store_directive", table_name="csp_violation_groups")
    op.drop_index("ix_csp_groups_store_status_last", table_name="csp_violation_groups")
    op.drop_index("ix_csp_violation_groups_tenant_id", table_name="csp_violation_groups")
    op.drop_index("ix_csp_violation_groups_store_id", table_name="csp_violation_groups")
    op.drop_table("csp_violation_groups")

    with op.batch_alter_table("stores") as batch_op:
        batch_op.drop_index("ix_stores_csp_ingest_token_hash")
        batch_op.drop_column("csp_total_reports_received")
        batch_op.drop_column("csp_last_report_at")
        batch_op.drop_column("csp_alert_cooldown_minutes")
        batch_op.drop_column("csp_alert_threshold")
        batch_op.drop_column("csp_ingest_token_encrypted")
        batch_op.drop_column("csp_ingest_token_hash")

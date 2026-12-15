"""Initial ScriptSentinel schema: tenants, stores, runs, script_snapshots, incidents.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-14 18:15:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # 1. tenants
    op.create_table(
        "tenants",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("api_key_hash", sa.String(length=64), nullable=False),
        sa.Column("api_key_prefix", sa.String(length=24), nullable=False),
        sa.Column("plan", sa.String(length=32), nullable=False, server_default="free"),
        sa.Column("max_stores", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("check_interval_minutes", sa.Integer(), nullable=False, server_default="360"),
        sa.Column("stripe_customer_id", sa.String(length=128), nullable=True),
        sa.Column("stripe_subscription_id", sa.String(length=128), nullable=True),
        sa.Column(
            "subscription_status", sa.String(length=32), nullable=False, server_default="inactive"
        ),
        sa.Column("alert_email", sa.String(length=320), nullable=True),
        sa.Column("slack_webhook_url", sa.String(length=2048), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_tenants"),
        sa.UniqueConstraint("email", name="uq_tenants_email"),
        sa.UniqueConstraint("api_key_hash", name="uq_tenants_api_key_hash"),
        sa.UniqueConstraint("stripe_customer_id", name="uq_tenants_stripe_customer_id"),
        sa.UniqueConstraint("stripe_subscription_id", name="uq_tenants_stripe_subscription_id"),
    )
    op.create_index("ix_tenants_email", "tenants", ["email"], unique=True)
    op.create_index("ix_tenants_api_key_hash", "tenants", ["api_key_hash"], unique=True)
    op.create_index("ix_tenants_stripe_customer_id", "tenants", ["stripe_customer_id"], unique=True)

    # 2. stores
    op.create_table(
        "stores",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("check_interval_minutes", sa.Integer(), nullable=False, server_default="360"),
        sa.Column("alert_email", sa.String(length=320), nullable=True),
        sa.Column("slack_webhook_url", sa.String(length=2048), nullable=True),
        sa.Column("baseline_mobile_screenshot_key", sa.String(length=512), nullable=True),
        sa.Column("baseline_desktop_screenshot_key", sa.String(length=512), nullable=True),
        sa.Column("last_status", sa.String(length=32), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_healthy_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_stores_tenant_id_tenants", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_stores"),
        sa.UniqueConstraint("tenant_id", "domain", name="uq_stores_tenant_domain"),
    )
    op.create_index("ix_stores_tenant_id", "stores", ["tenant_id"])
    op.create_index("ix_stores_domain", "stores", ["domain"])
    op.create_index("ix_stores_active_checked", "stores", ["is_active", "last_checked_at"])

    # 3. runs
    op.create_table(
        "runs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("store_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("public_token", sa.String(length=64), nullable=False),
        sa.Column("trigger", sa.String(length=32), nullable=False, server_default="public_audit"),
        sa.Column("store_url", sa.String(length=2048), nullable=False),
        sa.Column("store_domain", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
        sa.Column("product_used_url", sa.String(length=2048), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("checkout_hijack_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("duplicate_jquery_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("deprecated_script_tags_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("broken_scripts_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("js_errors_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("incidents_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("consensus_retested", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("consensus_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("mobile_ssim_score", sa.Float(), nullable=True),
        sa.Column("desktop_ssim_score", sa.Float(), nullable=True),
        sa.Column("visual_anomaly_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("video_mobile_key", sa.String(length=512), nullable=True),
        sa.Column("video_desktop_key", sa.String(length=512), nullable=True),
        sa.Column("screenshot_mobile_key", sa.String(length=512), nullable=True),
        sa.Column("screenshot_desktop_key", sa.String(length=512), nullable=True),
        sa.Column("diff_mobile_key", sa.String(length=512), nullable=True),
        sa.Column("diff_desktop_key", sa.String(length=512), nullable=True),
        sa.Column("report_payload", JSONB_VARIANT, nullable=False),
        sa.Column("ai_diagnosis", JSONB_VARIANT, nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["store_id"], ["stores.id"], name="fk_runs_store_id_stores", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_runs_tenant_id_tenants", ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_runs"),
        sa.UniqueConstraint("public_token", name="uq_runs_public_token"),
    )
    op.create_index("ix_runs_store_id", "runs", ["store_id"])
    op.create_index("ix_runs_tenant_id", "runs", ["tenant_id"])
    op.create_index("ix_runs_public_token", "runs", ["public_token"], unique=True)
    op.create_index("ix_runs_store_domain", "runs", ["store_domain"])
    op.create_index("ix_runs_status", "runs", ["status"])
    op.create_index("ix_runs_store_created", "runs", ["store_id", "created_at"])
    op.create_index("ix_runs_domain_created", "runs", ["store_domain", "created_at"])

    # 4. script_snapshots
    op.create_table(
        "script_snapshots",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("store_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("canonical_url", sa.String(length=1024), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("viewport", sa.String(length=16), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("previous_sha256", sa.String(length=64), nullable=True),
        sa.Column("hash_changed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("content_type", sa.String(length=255), nullable=True),
        sa.Column("is_third_party", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_script_tag_2027", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("shop_param", sa.String(length=255), nullable=True),
        sa.Column("is_broken", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("app_name", sa.String(length=160), nullable=True),
        sa.Column("app_category", sa.String(length=120), nullable=True),
        sa.Column("migration_hint", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["run_id"], ["runs.id"], name="fk_script_snapshots_run_id_runs", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["store_id"],
            ["stores.id"],
            name="fk_script_snapshots_store_id_stores",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_script_snapshots"),
    )
    op.create_index("ix_script_snapshots_run_id", "script_snapshots", ["run_id"])
    op.create_index("ix_script_snapshots_store_id", "script_snapshots", ["store_id"])
    op.create_index("ix_script_snapshots_canonical_url", "script_snapshots", ["canonical_url"])
    op.create_index("ix_script_snapshots_hostname", "script_snapshots", ["hostname"])
    op.create_index("ix_script_snapshots_sha256", "script_snapshots", ["sha256"])
    op.create_index(
        "ix_script_snapshots_store_canonical", "script_snapshots", ["store_id", "canonical_url"]
    )
    op.create_index(
        "ix_script_snapshots_run_2027", "script_snapshots", ["run_id", "is_script_tag_2027"]
    )

    # 5. incidents
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("store_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("incident_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
        sa.Column("viewport", sa.String(length=16), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence", JSONB_VARIANT, nullable=False),
        sa.Column("ai_summary", sa.Text(), nullable=True),
        sa.Column("ai_root_cause", sa.Text(), nullable=True),
        sa.Column("ai_remediation_steps", JSONB_VARIANT, nullable=False),
        sa.Column("ai_confidence", sa.Float(), nullable=True),
        sa.Column("ai_provider", sa.String(length=120), nullable=True),
        sa.Column("alert_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["run_id"], ["runs.id"], name="fk_incidents_run_id_runs", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["store_id"], ["stores.id"], name="fk_incidents_store_id_stores", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_incidents_tenant_id_tenants",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_incidents"),
    )
    op.create_index("ix_incidents_run_id", "incidents", ["run_id"])
    op.create_index("ix_incidents_store_id", "incidents", ["store_id"])
    op.create_index("ix_incidents_tenant_id", "incidents", ["tenant_id"])
    op.create_index("ix_incidents_incident_type", "incidents", ["incident_type"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_store_status", "incidents", ["store_id", "status"])
    op.create_index("ix_incidents_tenant_created", "incidents", ["tenant_id", "created_at"])

    # PostgreSQL-specific GIN indexes for fast JSONB querying
    if is_pg:
        op.create_index(
            "ix_runs_report_payload_gin",
            "runs",
            ["report_payload"],
            postgresql_using="gin",
        )
        op.create_index(
            "ix_incidents_evidence_gin",
            "incidents",
            ["evidence"],
            postgresql_using="gin",
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_index("ix_incidents_evidence_gin", table_name="incidents")
        op.drop_index("ix_runs_report_payload_gin", table_name="runs")

    op.drop_table("incidents")
    op.drop_table("script_snapshots")
    op.drop_table("runs")
    op.drop_table("stores")
    op.drop_table("tenants")

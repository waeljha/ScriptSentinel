"""Add tenant 7-day grace period columns, welcome email timestamp, and Stripe webhook idempotency ledger.

Revision ID: 0005_billing_grace_and_webhooks
Revises: 0004_ai_readiness
Create Date: 2026-12-20 18:10:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0005_billing_grace_and_webhooks"
down_revision: str | None = "0004_ai_readiness"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("tenants") as batch_op:
        batch_op.add_column(
            sa.Column("payment_failed_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("grace_period_ends_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("welcome_email_sent_at", sa.DateTime(timezone=True), nullable=True)
        )
    op.create_index(
        "ix_tenants_grace_period_ends_at",
        "tenants",
        ["grace_period_ends_at"],
    )

    op.create_table(
        "stripe_webhook_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column(
            "tenant_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("event_id", name="uq_stripe_webhook_events_event_id"),
    )
    op.create_index(
        "ix_stripe_webhook_events_event_id",
        "stripe_webhook_events",
        ["event_id"],
    )
    op.create_index(
        "ix_stripe_webhook_events_tenant_id",
        "stripe_webhook_events",
        ["tenant_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_stripe_webhook_events_tenant_id", table_name="stripe_webhook_events")
    op.drop_index("ix_stripe_webhook_events_event_id", table_name="stripe_webhook_events")
    op.drop_table("stripe_webhook_events")

    op.drop_index("ix_tenants_grace_period_ends_at", table_name="tenants")
    with op.batch_alter_table("tenants") as batch_op:
        batch_op.drop_column("welcome_email_sent_at")
        batch_op.drop_column("grace_period_ends_at")
        batch_op.drop_column("payment_failed_at")

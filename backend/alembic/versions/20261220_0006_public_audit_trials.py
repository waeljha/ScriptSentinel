"""Add public_audit_trials table for strict 1-free-audit enforcement per IP/GPU/device/cookie.

Revision ID: 0006_public_audit_trials
Revises: 0005_billing_grace_and_webhooks
Create Date: 2026-12-20 23:25:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006_public_audit_trials"
down_revision: str | None = "0005_billing_grace_and_webhooks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "public_audit_trials",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "run_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("public_token", sa.String(length=64), nullable=False),
        sa.Column("store_domain", sa.String(length=255), nullable=False),
        sa.Column("ip_hash", sa.String(length=64), nullable=False),
        sa.Column("fingerprint_hash", sa.String(length=64), nullable=True),
        sa.Column("gpu_hash", sa.String(length=64), nullable=True),
        sa.Column("cookie_token_hash", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_public_audit_trials_run_id", "public_audit_trials", ["run_id"])
    op.create_index("ix_public_audit_trials_ip_hash", "public_audit_trials", ["ip_hash"])
    op.create_index("ix_public_audit_trials_fp_hash", "public_audit_trials", ["fingerprint_hash"])
    op.create_index("ix_public_audit_trials_gpu_hash", "public_audit_trials", ["gpu_hash"])
    op.create_index(
        "ix_public_audit_trials_cookie_hash",
        "public_audit_trials",
        ["cookie_token_hash"],
    )


def downgrade() -> None:
    op.drop_index("ix_public_audit_trials_cookie_hash", table_name="public_audit_trials")
    op.drop_index("ix_public_audit_trials_gpu_hash", table_name="public_audit_trials")
    op.drop_index("ix_public_audit_trials_fp_hash", table_name="public_audit_trials")
    op.drop_index("ix_public_audit_trials_ip_hash", table_name="public_audit_trials")
    op.drop_index("ix_public_audit_trials_run_id", table_name="public_audit_trials")
    op.drop_table("public_audit_trials")

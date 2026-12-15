"""Add TTL expiration and real-time progress columns to runs table.

Revision ID: 0003_audit_ttl_and_progress
Revises: 0002_add_flows_table
Create Date: 2026-12-15 18:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0003_audit_ttl_and_progress"
down_revision: str | None = "0002_add_flows_table"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    with op.batch_alter_table("runs") as batch_op:
        batch_op.add_column(
            sa.Column(
                "progress_step",
                sa.String(length=48),
                nullable=False,
                server_default="queued",
            )
        )
        batch_op.add_column(
            sa.Column(
                "progress_percent",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch_op.add_column(
            sa.Column(
                "partial_results",
                JSONB_VARIANT,
                nullable=True,
            )
        )
        batch_op.add_column(
            sa.Column(
                "expires_at",
                sa.DateTime(timezone=True),
                nullable=True,
            )
        )
        batch_op.create_index("ix_runs_expires_at", ["expires_at"])

    op.execute(sa.text("UPDATE runs SET partial_results = '{}' WHERE partial_results IS NULL"))


def downgrade() -> None:
    with op.batch_alter_table("runs") as batch_op:
        batch_op.drop_index("ix_runs_expires_at")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("partial_results")
        batch_op.drop_column("progress_percent")
        batch_op.drop_column("progress_step")

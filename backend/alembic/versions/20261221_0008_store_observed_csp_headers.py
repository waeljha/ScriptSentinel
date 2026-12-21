"""Add observed live production CSP header columns to stores table.

Revision ID: 0008_store_observed_csp_headers
Revises: 0007_csp_monitoring_and_alerts
Create Date: 2026-12-21 00:40:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0008_store_observed_csp_headers"
down_revision: str | None = "0007_csp_monitoring_and_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("stores") as batch_op:
        batch_op.add_column(sa.Column("observed_csp_header", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("observed_csp_report_only_header", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("observed_reporting_endpoints", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("observed_csp_captured_at", sa.DateTime(timezone=True), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("stores") as batch_op:
        batch_op.drop_column("observed_csp_captured_at")
        batch_op.drop_column("observed_reporting_endpoints")
        batch_op.drop_column("observed_csp_report_only_header")
        batch_op.drop_column("observed_csp_header")

"""Persist AI readiness scan results on audit runs.

Revision ID: 0004_ai_readiness
Revises: 0003_audit_ttl_and_progress
Create Date: 2026-12-20 15:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004_ai_readiness"
down_revision: str | None = "0003_audit_ttl_and_progress"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.add_column(
        "runs",
        sa.Column("ai_readiness_json", JSONB_VARIANT, nullable=True),
    )


def downgrade() -> None:
    op.drop_column("runs", "ai_readiness_json")

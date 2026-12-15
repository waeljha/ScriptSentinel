"""Add self-healing checkout flows JSONB table.

Revision ID: 0002_add_flows_table
Revises: 0001_initial_schema
Create Date: 2026-12-14 20:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0002_add_flows_table"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    op.create_table(
        "flows",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("store_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("store_domain", sa.String(length=255), nullable=False),
        sa.Column("recipe", JSONB_VARIANT, nullable=False),
        sa.Column("is_valid", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("failure_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_succeeded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_failed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["store_id"], ["stores.id"], name="fk_flows_store_id_stores", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_flows"),
        sa.UniqueConstraint("store_domain", name="uq_flows_store_domain"),
    )
    op.create_index("ix_flows_store_id", "flows", ["store_id"])
    op.create_index("ix_flows_store_domain", "flows", ["store_domain"])
    op.create_index("ix_flows_domain_valid", "flows", ["store_domain", "is_valid"])

    if is_pg:
        op.create_index(
            "ix_flows_recipe_gin",
            "flows",
            ["recipe"],
            postgresql_using="gin",
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_index("ix_flows_recipe_gin", table_name="flows")

    op.drop_table("flows")

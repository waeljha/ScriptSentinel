"""Add tenant co-branding columns (brand_logo_url, brand_accent_color) for agency white-label PDFs.

Revision ID: 0010_tenant_branding
Revises: 0009_auth_sessions_and_scoped_api_keys
Create Date: 2026-12-21 02:30:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0010_tenant_branding"
down_revision: str | None = "0009_auth_sessions_and_scoped_api_keys"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "tenants",
        sa.Column("brand_logo_url", sa.String(length=2048), nullable=True),
    )
    op.add_column(
        "tenants",
        sa.Column("brand_accent_color", sa.String(length=32), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("tenants", "brand_accent_color")
    op.drop_column("tenants", "brand_logo_url")

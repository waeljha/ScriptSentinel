"""SQLAlchemy declarative base, metadata naming conventions, and dialect-portable types."""

from __future__ import annotations

from sqlalchemy import JSON, MetaData, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncAttrs
from sqlalchemy.orm import DeclarativeBase

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# Uses native PostgreSQL JSONB in production while staying portable for SQLite unit tests.
JSONBType = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")


class Base(AsyncAttrs, DeclarativeBase):
    """Declarative base for all ScriptSentinel ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)

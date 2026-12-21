"""Async SQLAlchemy engine & session lifecycle management."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import Settings, get_settings


class DatabaseManager:
    """Manages an async SQLAlchemy engine and session factory."""

    def __init__(self, database_url: str, *, echo: bool = False) -> None:
        self._database_url = database_url
        self._echo = echo
        self._engine: AsyncEngine | None = None
        self._session_factory: async_sessionmaker[AsyncSession] | None = None

    @property
    def engine(self) -> AsyncEngine:
        if self._engine is None:
            is_sqlite = self._database_url.startswith("sqlite")
            engine_kwargs: dict[str, Any] = {
                "echo": self._echo,
                "pool_pre_ping": True,
            }
            if is_sqlite:
                engine_kwargs["connect_args"] = {"timeout": 30}
            else:
                engine_kwargs["pool_size"] = 10
                engine_kwargs["max_overflow"] = 20
            self._engine = create_async_engine(self._database_url, **engine_kwargs)
            if is_sqlite:

                @event.listens_for(self._engine.sync_engine, "connect")
                def _configure_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
                    cursor = dbapi_conn.cursor()
                    try:
                        cursor.execute("PRAGMA journal_mode=WAL")
                        cursor.execute("PRAGMA synchronous=NORMAL")
                        cursor.execute("PRAGMA busy_timeout=15000")
                    finally:
                        cursor.close()

            self._session_factory = async_sessionmaker(
                bind=self._engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        return self._engine

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        if self._session_factory is None:
            _ = self.engine
        assert self._session_factory is not None
        return self._session_factory

    async def close(self) -> None:
        if self._engine is not None:
            await self._engine.dispose()
            self._engine = None
            self._session_factory = None


_db_manager: DatabaseManager | None = None


def get_db_manager(settings: Settings | None = None) -> DatabaseManager:
    """Return the process-wide DatabaseManager instance."""
    global _db_manager
    if _db_manager is None:
        cfg = settings or get_settings()
        _db_manager = DatabaseManager(cfg.database_url)
    return _db_manager


def reset_db_manager() -> None:
    """Clear the cached global DatabaseManager (used on shutdown/tests)."""
    global _db_manager
    _db_manager = None


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding an async SQLAlchemy session."""
    factory = get_db_manager().session_factory
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise

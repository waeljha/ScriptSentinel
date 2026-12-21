"""Persistence repositories for self-healing Shopify checkout recipes (`flows` JSONB)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import CheckoutFlow
from app.scanner.models import CheckoutFlowRecipe


class FlowRepository(Protocol):
    """Persistence interface for self-healing checkout recipes (`flows`)."""

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        """Return a valid memorized recipe for `store_domain`, or `None` if absent/invalid."""

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        """Persist or update a winning self-healing recipe for `store_domain`."""

    async def reset_recipe(self, store_domain: str) -> None:
        """Invalidate and clear a cached recipe after a replay failure."""


class InMemoryFlowRepository:
    """In-memory `FlowRepository` for standalone CLI executions and unit tests."""

    def __init__(self) -> None:
        self._recipes: dict[str, CheckoutFlowRecipe] = {}
        self.reset_count: int = 0
        self.save_count: int = 0

    @staticmethod
    def _norm(domain: str) -> str:
        return (domain or "").strip().lower().rstrip(".")

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        return self._recipes.get(self._norm(store_domain))

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        self._recipes[self._norm(store_domain)] = recipe
        self.save_count += 1

    async def reset_recipe(self, store_domain: str) -> None:
        key = self._norm(store_domain)
        if key in self._recipes:
            del self._recipes[key]
        self.reset_count += 1


class SQLAlchemyFlowRepository:
    """Async SQLAlchemy repository persisting winning funnel recipes in `flows` JSONB."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._session = session
        self._session_factory = session_factory

    @staticmethod
    def _norm(domain: str) -> str:
        return (domain or "").strip().lower().rstrip(".")

    @staticmethod
    async def _get_recipe_with_session(
        session: AsyncSession,
        norm_domain: str,
    ) -> CheckoutFlowRecipe | None:
        stmt = select(CheckoutFlow).where(
            CheckoutFlow.store_domain == norm_domain,
            CheckoutFlow.is_valid.is_(True),
        )
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is None or not row.recipe:
            return None
        try:
            return CheckoutFlowRecipe.model_validate(row.recipe)
        except ValueError:
            return None

    async def get_recipe(self, store_domain: str) -> CheckoutFlowRecipe | None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return None
        if self._session_factory is not None:
            async with self._session_factory() as short_session:
                return await self._get_recipe_with_session(short_session, norm_domain)
        return await self._get_recipe_with_session(self._session, norm_domain)

    @staticmethod
    async def _save_recipe_with_session(
        session: AsyncSession,
        norm_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None,
        commit: bool,
    ) -> None:
        now = datetime.now(UTC)
        payload = recipe.model_dump(mode="json")

        stmt = select(CheckoutFlow).where(CheckoutFlow.store_domain == norm_domain)
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = CheckoutFlow(
                store_id=store_id,
                store_domain=norm_domain,
                recipe=payload,
                is_valid=True,
                failure_count=0,
                last_succeeded_at=now,
            )
            session.add(row)
        else:
            if store_id is not None and row.store_id is None:
                row.store_id = store_id
            row.recipe = payload
            row.is_valid = True
            row.failure_count = 0
            row.last_succeeded_at = now
            row.updated_at = now
        if commit:
            await session.commit()
        else:
            await session.flush()

    async def save_recipe(
        self,
        store_domain: str,
        recipe: CheckoutFlowRecipe,
        *,
        store_id: uuid.UUID | None = None,
    ) -> None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return
        if self._session_factory is not None:
            async with self._session_factory() as short_session:
                await self._save_recipe_with_session(
                    short_session,
                    norm_domain,
                    recipe,
                    store_id=store_id,
                    commit=True,
                )
            return
        await self._save_recipe_with_session(
            self._session,
            norm_domain,
            recipe,
            store_id=store_id,
            commit=False,
        )

    @staticmethod
    async def _reset_recipe_with_session(
        session: AsyncSession,
        norm_domain: str,
        *,
        commit: bool,
    ) -> None:
        stmt = select(CheckoutFlow).where(CheckoutFlow.store_domain == norm_domain)
        row = (await session.execute(stmt)).scalar_one_or_none()
        if row is not None:
            now = datetime.now(UTC)
            row.recipe = {}
            row.is_valid = False
            row.failure_count = (row.failure_count or 0) + 1
            row.last_failed_at = now
            row.updated_at = now
            if commit:
                await session.commit()
            else:
                await session.flush()

    async def reset_recipe(self, store_domain: str) -> None:
        norm_domain = self._norm(store_domain)
        if not norm_domain:
            return
        if self._session_factory is not None:
            async with self._session_factory() as short_session:
                await self._reset_recipe_with_session(
                    short_session,
                    norm_domain,
                    commit=True,
                )
            return
        await self._reset_recipe_with_session(
            self._session,
            norm_domain,
            commit=False,
        )

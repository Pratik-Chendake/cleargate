"""SQLAlchemy 2 async engine, session management, Windows event loop guard, and tenant tx helper."""

from __future__ import annotations

import asyncio
import sys
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db.config import DatabaseSettings, get_database_settings

_ENGINE: AsyncEngine | None = None
_SESSION_FACTORY: async_sessionmaker[AsyncSession] | None = None


def configure_windows_event_loop() -> bool:
    """Ensure Windows uses SelectorEventLoopPolicy required by psycopg3 async.

    Returns True if the policy was updated, False otherwise.
    """
    if sys.platform != "win32":
        return False

    selector_policy_cls = getattr(asyncio, "WindowsSelectorEventLoopPolicy", None)
    proactor_policy_cls = getattr(asyncio, "WindowsProactorEventLoopPolicy", None)
    if selector_policy_cls is None:
        return False

    current_policy = asyncio.get_event_loop_policy()
    if proactor_policy_cls is not None and isinstance(current_policy, proactor_policy_cls):
        asyncio.set_event_loop_policy(selector_policy_cls())
        return True
    if not isinstance(current_policy, selector_policy_cls):
        asyncio.set_event_loop_policy(selector_policy_cls())
        return True
    return False


# Apply immediately on module import so psycopg3 async pools work out of the box on Windows.
configure_windows_event_loop()


def validate_org_id(org_id: uuid.UUID | str | None) -> uuid.UUID:
    """Fail-closed validation of tenant organization_id before setting Postgres GUC."""
    if org_id is None:
        raise ValueError("organization_id is required for tenant-scoped database transaction")
    if isinstance(org_id, uuid.UUID):
        parsed = org_id
    elif isinstance(org_id, str):
        raw = org_id.strip()
        if not raw:
            raise ValueError("organization_id must not be blank")
        parsed = uuid.UUID(raw)
    else:
        raise TypeError("organization_id must be a UUID or UUID string")

    if parsed.int == 0:
        raise ValueError("organization_id must not be the nil UUID")
    return parsed


def build_async_engine(
    database_url: str | None = None,
    *,
    settings: DatabaseSettings | None = None,
    **engine_kwargs: Any,
) -> AsyncEngine:
    """Create a configured SQLAlchemy 2 AsyncEngine for psycopg3."""
    configure_windows_event_loop()
    cfg = settings or get_database_settings()
    url = database_url or cfg.async_runtime_url

    kwargs: dict[str, Any] = {
        "pool_pre_ping": True,
        "pool_size": cfg.db_pool_size,
        "max_overflow": cfg.db_max_overflow,
        "pool_timeout": cfg.db_pool_timeout,
        "pool_recycle": cfg.db_pool_recycle,
        "echo": cfg.db_echo,
    }
    kwargs.update(engine_kwargs)
    return create_async_engine(url, **kwargs)


def get_engine() -> AsyncEngine:
    """Return process-wide cached AsyncEngine."""
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = build_async_engine()
    return _ENGINE


def get_session_factory(engine: AsyncEngine | None = None) -> async_sessionmaker[AsyncSession]:
    """Return process-wide cached async_sessionmaker (or bind to a specific engine)."""
    global _SESSION_FACTORY
    if engine is not None:
        return async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    if _SESSION_FACTORY is None:
        _SESSION_FACTORY = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _SESSION_FACTORY


async def dispose_engine() -> None:
    """Dispose cached AsyncEngine and reset session factory (for lifespan shutdown/tests)."""
    global _ENGINE, _SESSION_FACTORY
    if _ENGINE is not None:
        await _ENGINE.dispose()
    _ENGINE = None
    _SESSION_FACTORY = None


async def set_tenant_guc(session: AsyncSession, org_id: uuid.UUID | str) -> uuid.UUID:
    """Bind transaction-local PostgreSQL GUC app.current_org_id via set_config(..., true)."""
    parsed_org_id = validate_org_id(org_id)
    await session.execute(
        text("SELECT set_config('app.current_org_id', :org_id, true)"),
        {"org_id": str(parsed_org_id)},
    )
    return parsed_org_id


@asynccontextmanager
async def with_tenant_tx(
    org_id: uuid.UUID | str,
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    session: AsyncSession | None = None,
) -> AsyncIterator[AsyncSession]:
    """Execute a transaction with fail-closed transaction-local tenant RLS GUC bound.

    Uses `SELECT set_config('app.current_org_id', :org_id, true)` inside an explicit
    transaction so pooled connections never retain tenant context after commit/rollback.
    """
    parsed_org_id = validate_org_id(org_id)

    if session is not None:
        if session.in_transaction():
            await set_tenant_guc(session, parsed_org_id)
            yield session
        else:
            async with session.begin():
                await set_tenant_guc(session, parsed_org_id)
                yield session
        return

    factory = session_factory or get_session_factory()
    async with factory() as new_session, new_session.begin():
        await set_tenant_guc(new_session, parsed_org_id)
        yield new_session


@asynccontextmanager
async def with_system_tx(
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> AsyncIterator[AsyncSession]:
    """Execute a transaction WITHOUT setting app.current_org_id.

    Intended strictly for global non-tenant tables (e.g., users, roles, subscription_plans).
    Queries against RLS-forced tenant tables fail closed and return 0 rows.
    """
    factory = session_factory or get_session_factory()
    async with factory() as session, session.begin():
        yield session


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a raw AsyncSession (caller must use with_tenant_tx or set_tenant_guc)."""
    factory = get_session_factory()
    async with factory() as session:
        yield session

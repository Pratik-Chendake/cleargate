"""Async Alembic migration environment for privacy-core."""

from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context
from app.db.config import DatabaseSettings, normalize_async_database_url
from app.db.models import Base
from app.db.session import configure_windows_event_loop

configure_windows_event_loop()

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_migrator_url() -> str:
    """Resolve migrator URL prioritizing DATABASE_MIGRATOR_URL over DATABASE_URL and alembic.ini."""
    env_migrator = os.environ.get("DATABASE_MIGRATOR_URL")
    if env_migrator:
        return normalize_async_database_url(env_migrator)
    env_runtime = os.environ.get("DATABASE_URL")
    if env_runtime:
        return normalize_async_database_url(env_runtime)
    ini_url = config.get_main_option("sqlalchemy.url")
    if ini_url:
        return normalize_async_database_url(ini_url)
    return DatabaseSettings().async_migrator_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_migrator_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Execute migrations synchronously within an async connection callback."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Create async engine and execute migrations."""
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_migrator_url()

    connectable = async_engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configure_windows_event_loop()
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()

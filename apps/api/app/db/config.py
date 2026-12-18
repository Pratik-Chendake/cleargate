"""Database configuration and URL normalization for privacy-core."""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def normalize_async_database_url(url: str) -> str:
    """Normalize PostgreSQL connection URLs to SQLAlchemy 2 psycopg3 async dialect."""
    cleaned = url.strip()
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql+psycopg2://"):
        cleaned = "postgresql+psycopg://" + cleaned[len("postgresql+psycopg2://") :]
    elif cleaned.startswith("postgresql+asyncpg://"):
        cleaned = "postgresql+psycopg://" + cleaned[len("postgresql+asyncpg://") :]
    elif cleaned.startswith("postgresql://"):
        cleaned = "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


class DatabaseSettings(BaseSettings):
    """Runtime and migrator database settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = Field(
        default="postgresql+psycopg://app_runtime:change_me_runtime@localhost:5432/privacy_core",
        validation_alias="DATABASE_URL",
    )
    database_migrator_url: str | None = Field(
        default=None,
        validation_alias="DATABASE_MIGRATOR_URL",
    )
    db_pool_size: int = Field(default=10, ge=1, le=100, validation_alias="DB_POOL_SIZE")
    db_max_overflow: int = Field(default=10, ge=0, le=100, validation_alias="DB_MAX_OVERFLOW")
    db_pool_timeout: int = Field(default=30, ge=1, le=300, validation_alias="DB_POOL_TIMEOUT")
    db_pool_recycle: int = Field(default=1800, ge=60, le=86400, validation_alias="DB_POOL_RECYCLE")
    db_echo: bool = Field(default=False, validation_alias="DB_ECHO")

    @property
    def async_runtime_url(self) -> str:
        return normalize_async_database_url(self.database_url)

    @property
    def async_migrator_url(self) -> str:
        target = self.database_migrator_url or os.environ.get("DATABASE_MIGRATOR_URL") or self.database_url
        return normalize_async_database_url(target)


@lru_cache(maxsize=1)
def get_database_settings() -> DatabaseSettings:
    """Return cached DatabaseSettings instance."""
    return DatabaseSettings()

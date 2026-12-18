"""Application configuration for privacy-core control plane."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict

    _HAS_PYDANTIC_SETTINGS = True
except ImportError:  # pragma: no cover - fallback when pydantic-settings not installed
    BaseSettings = BaseModel  # type: ignore[misc, assignment]
    SettingsConfigDict = dict  # type: ignore[misc, assignment]
    _HAS_PYDANTIC_SETTINGS = False


class Settings(BaseSettings):
    """Control-plane runtime configuration with India-residency defaults."""

    if _HAS_PYDANTIC_SETTINGS:
        model_config = SettingsConfigDict(
            env_prefix="PRIVACY_CORE_",
            env_file=".env",
            extra="ignore",
        )

    app_name: str = "Document Privacy Workspace Control Plane"
    app_version: str = "0.1.0"
    environment: Literal["local", "dev", "staging", "production"] = "local"
    api_prefix: str = "/api/v1"
    region: str = "blr1"

    # Database
    database_url: str = "postgresql+psycopg://app_runtime:dev@localhost:5432/privacy_core"

    # Object Storage (DO Spaces blr1 / AWS ap-south-1 / local MinIO)
    storage_backend: Literal["memory", "s3"] = "memory"
    s3_endpoint_url: str | None = None
    s3_region: str = "blr1"
    s3_bucket: str = "privacy-workspace-blr1"
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None
    s3_presign_ttl_seconds: int = Field(default=300, ge=60, le=300)
    s3_force_path_style: bool = True

    # KMS / HMAC / Auth
    kms_provider: Literal["local", "aws_mumbai"] = "local"
    aws_kms_key_id: str | None = None
    hmac_secret_key: str = "dev-only-change-in-production-hmac-secret-32b"
    jwt_secret_key: str = "dev-only-insecure-secret-change-in-production-32bytes!"
    jwt_algorithm: str = "HS256"
    dev_storage_signing_secret: str = "dev-only-storage-presign-secret-32bytes"
    trust_proxy_headers: bool = False

    # Upload & Worker Limits
    max_upload_bytes: int = 50 * 1024 * 1024  # 50 MiB
    max_pages_per_doc: int = 100

    # Procrastinate
    job_dispatcher_backend: Literal["memory", "procrastinate"] = "memory"

    # Dev-only localhost spike bridge (strictly disabled in staging/production)
    enable_dev_spike_bridge: bool = False
    allow_dev_header_auth: bool = False

    # CORS
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    @classmethod
    def from_env(cls) -> Settings:
        """Load settings cleanly even when pydantic-settings is not installed."""
        if _HAS_PYDANTIC_SETTINGS:
            return cls()
        kwargs: dict[str, object] = {}
        for field_name in cls.model_fields:
            env_key = f"PRIVACY_CORE_{field_name.upper()}"
            if env_key in os.environ:
                kwargs[field_name] = os.environ[env_key]
        return cls(**kwargs)  # type: ignore[arg-type]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings.from_env()

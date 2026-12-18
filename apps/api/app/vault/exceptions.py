"""Vault domain exceptions with RFC 9457 error metadata."""

from __future__ import annotations

from typing import Any


class VaultError(Exception):
    """Base error for KMS and pseudonym vault operations."""

    status_code: int = 500
    code: str = "VAULT_INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details: dict[str, Any] = details or {}

    def to_envelope(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "request_id": request_id,
                "details": self.details,
            }
        }


class VaultForbiddenEntityError(VaultError):
    """Raised when an entity type is permanently barred from vault storage."""

    status_code = 422
    code = "VAULT_FORBIDDEN_ENTITY_TYPE"


class VaultCryptoError(VaultError):
    """Raised on AES-256-GCM encryption/decryption or AAD validation failure."""

    status_code = 400
    code = "VAULT_CRYPTO_ERROR"


class KmsProviderError(VaultError):
    """Raised when KMS data-key generation or decryption fails."""

    status_code = 503
    code = "VAULT_KMS_UNAVAILABLE"


class VaultPermissionError(VaultError):
    """Raised when caller lacks vault:restore or vault:pseudonymize permission."""

    status_code = 403
    code = "VAULT_PERMISSION_DENIED"

"""Vault service combining KMS envelope encryption, RBAC checks, and tenant key tracking."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

import structlog

from app.vault.crypto import (
    BLOCKED_ENTITY_TYPES,
    EnvelopeCipher,
    VaultCiphertextBundle,
    assert_entity_allowed_for_vault,
)
from app.vault.exceptions import VaultPermissionError
from app.vault.providers import KMSProvider

logger = structlog.get_logger(__name__)

VAULT_PSEUDONYMIZE_PERM = "vault:pseudonymize"
VAULT_RESTORE_PERM = "vault:restore"


@runtime_checkable
class VaultRepository(Protocol):
    """Persistence contract for encrypted pseudonym_mappings."""

    def save_mapping(self, bundle: VaultCiphertextBundle) -> None: ...

    def get_mapping(
        self, org_id: str, scope_id: str, token: str
    ) -> VaultCiphertextBundle | None: ...


class InMemoryVaultRepository:
    """Thread-unsafe/test in-memory store for unit and integration tests."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str, str], VaultCiphertextBundle] = {}

    def save_mapping(self, bundle: VaultCiphertextBundle) -> None:
        assert_entity_allowed_for_vault(bundle.entity_type)
        key = (bundle.org_id, bundle.scope_id, bundle.token)
        self._records[key] = bundle

    def get_mapping(
        self, org_id: str, scope_id: str, token: str
    ) -> VaultCiphertextBundle | None:
        return self._records.get((org_id, scope_id, token))


@dataclass(frozen=True, slots=True)
class VaultActor:
    """Minimal RBAC context passed into VaultService operations."""

    user_id: str | UUID
    org_id: str | UUID
    role: str
    permissions: frozenset[str]
    mfa_verified: bool = False


class VaultService:
    """High-level vault service enforcing RBAC, AAD binding, and entity blocklists."""

    def __init__(
        self,
        kms_provider: KMSProvider,
        repository: VaultRepository | None = None,
        *,
        default_key_id: str = "alias/cleargate-dev-cmk",
        audit_hook: Callable[[str, dict[str, str]], None] | None = None,
    ) -> None:
        self._kms = kms_provider
        self._cipher = EnvelopeCipher(kms_provider)
        self._repo = repository or InMemoryVaultRepository()
        self._default_key_id = default_key_id
        self._audit_hook = audit_hook

    @staticmethod
    def _ensure_actor_permission(actor: VaultActor, permission: str, org_id: str | UUID) -> None:
        if str(actor.org_id) != str(org_id):
            raise VaultPermissionError(
                "Cross-organization vault access denied.",
                code="VAULT_TENANT_MISMATCH",
            )
        if permission not in actor.permissions:
            raise VaultPermissionError(
                f"Role '{actor.role}' lacks '{permission}' permission.",
                code="VAULT_PERMISSION_DENIED",
                details={"required_permission": permission, "role": actor.role},
            )
        if permission == VAULT_RESTORE_PERM and actor.role in {"owner", "admin"} and not actor.mfa_verified:
            raise VaultPermissionError(
                "Verified TOTP MFA session is required for vault:restore.",
                code="AUTH_MFA_REQUIRED",
            )

    @staticmethod
    def compute_value_hmac(hmac_key: bytes, org_id: str | UUID, plaintext: str) -> str:
        """Deterministic tenant-scoped HMAC-SHA256 for entity deduplication without raw PII."""
        msg = f"{org_id}|".encode() + plaintext.encode("utf-8")
        return hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()

    def store_pseudonym(
        self,
        *,
        actor: VaultActor | None = None,
        org_id: str | UUID,
        scope_id: str | UUID,
        token: str,
        entity_type: str,
        plaintext: str,
        kms_key_id: str | None = None,
    ) -> VaultCiphertextBundle:
        """Validate entity policy, encrypt with envelope AES-256-GCM, and persist."""
        if actor is not None:
            self._ensure_actor_permission(actor, VAULT_PSEUDONYMIZE_PERM, org_id)

        assert_entity_allowed_for_vault(entity_type)
        bundle = self._cipher.encrypt(
            org_id=org_id,
            scope_id=scope_id,
            token=token,
            entity_type=entity_type,
            plaintext=plaintext,
            kms_key_id=kms_key_id or self._default_key_id,
        )
        self._repo.save_mapping(bundle)
        logger.info(
            "vault.pseudonym_stored",
            org_id=str(org_id),
            scope_id=str(scope_id),
            entity_type=bundle.entity_type,
            kms_provider=bundle.kms_provider,
        )
        if self._audit_hook is not None:
            self._audit_hook(
                "vault.pseudonym_stored",
                {
                    "org_id": str(org_id),
                    "scope_id": str(scope_id),
                    "entity_type": bundle.entity_type,
                },
            )
        return bundle

    def restore_pseudonym(
        self,
        *,
        actor: VaultActor,
        org_id: str | UUID,
        scope_id: str | UUID,
        token: str,
        bundle: VaultCiphertextBundle | None = None,
    ) -> str:
        """Restore plaintext from vault. Strictly requires ``vault:restore`` permission."""
        self._ensure_actor_permission(actor, VAULT_RESTORE_PERM, org_id)

        target = bundle or self._repo.get_mapping(str(org_id), str(scope_id), token)
        if target is None:
            raise VaultPermissionError(
                "Pseudonym token not found in tenant vault.",
                code="VAULT_TOKEN_NOT_FOUND",
                status_code=404,
            )
        plaintext = self._cipher.decrypt(
            bundle=target,
            org_id=org_id,
            scope_id=scope_id,
            token=token,
        )
        logger.info(
            "vault.pseudonym_restored",
            org_id=str(org_id),
            scope_id=str(scope_id),
            actor_id=str(actor.user_id),
            entity_type=target.entity_type,
        )
        if self._audit_hook is not None:
            self._audit_hook(
                "vault.pseudonym_restored",
                {
                    "org_id": str(org_id),
                    "scope_id": str(scope_id),
                    "actor_id": str(actor.user_id),
                    "entity_type": target.entity_type,
                },
            )
        return plaintext

    def health_check(self, key_id: str | None = None) -> bool:
        return self._kms.health_check(key_id or self._default_key_id)


__all__ = [
    "BLOCKED_ENTITY_TYPES",
    "EnvelopeCipher",
    "InMemoryVaultRepository",
    "VaultActor",
    "VaultCiphertextBundle",
    "VaultRepository",
    "VaultService",
]

"""AES-256-GCM envelope cryptography with strict AAD binding and entity blocklist."""

from __future__ import annotations

import os
from dataclasses import dataclass
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.vault.exceptions import VaultCryptoError, VaultForbiddenEntityError
from app.vault.providers import KMSProvider

NONCE_SIZE_BYTES = 12  # 96-bit nonce required for AES-256-GCM
AES_256_KEY_BYTES = 32
CIPHER_ALGORITHM = "AES-256-GCM"

# Entities permanently barred from pseudonym_mappings / reversible vault storage.
BLOCKED_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "AADHAAR",
        "PASSWORD",
        "CVV",
        "API_KEY",
        "PRIVATE_KEY",
    }
)


def normalize_entity_type(entity_type: str) -> str:
    """Normalize an entity type label for deterministic policy checks."""
    return entity_type.strip().upper().replace("-", "_").replace(" ", "_")


def assert_entity_allowed_for_vault(entity_type: str) -> str:
    """Reject Aadhaar, credentials, CVVs, API keys, and private keys before encryption."""
    normalized = normalize_entity_type(entity_type)
    if not normalized:
        raise VaultForbiddenEntityError("entity_type must not be empty.")
    if normalized in BLOCKED_ENTITY_TYPES or any(
        blocked in normalized for blocked in BLOCKED_ENTITY_TYPES
    ):
        raise VaultForbiddenEntityError(
            f"Entity type '{normalized}' is permanently forbidden in the pseudonym vault.",
            details={"entity_type": normalized},
        )
    return normalized


def _validate_aad_part(label: str, value: str | UUID) -> str:
    text = str(value).strip()
    if not text:
        raise VaultCryptoError(f"AAD component '{label}' must be non-empty.")
    if "|" in text or "\x00" in text:
        raise VaultCryptoError(f"AAD component '{label}' contains forbidden delimiter characters.")
    return text


def build_vault_aad(org_id: str | UUID, scope_id: str | UUID, token: str) -> bytes:
    """Construct canonical AAD bytes: ``{org_id}|{scope_id}|{token}``."""
    org_part = _validate_aad_part("org_id", org_id)
    scope_part = _validate_aad_part("scope_id", scope_id)
    token_part = _validate_aad_part("token", token)
    return f"{org_part}|{scope_part}|{token_part}".encode()


def _zero_bytearray(buf: bytearray) -> None:
    for idx in range(len(buf)):
        buf[idx] = 0


@dataclass(frozen=True, slots=True)
class VaultCiphertextBundle:
    """Envelope-encrypted vault record ready for persistence."""

    org_id: str
    scope_id: str
    token: str
    entity_type: str
    kms_key_id: str
    encrypted_dek: bytes
    nonce: bytes
    ciphertext: bytes
    algorithm: str = CIPHER_ALGORITHM
    kms_provider: str = ""


class EnvelopeCipher:
    """Per-record AES-256-GCM envelope encryption backed by a KMSProvider."""

    def __init__(self, kms_provider: KMSProvider) -> None:
        self._kms = kms_provider

    @staticmethod
    def _encryption_context(org_id: str, scope_id: str) -> dict[str, str]:
        return {
            "organization_id": org_id,
            "scope_id": scope_id,
        }

    def encrypt(
        self,
        *,
        org_id: str | UUID,
        scope_id: str | UUID,
        token: str,
        entity_type: str,
        plaintext: str,
        kms_key_id: str,
    ) -> VaultCiphertextBundle:
        """Encrypt plaintext with a fresh DEK, 96-bit random nonce, and bound AAD."""
        allowed_entity = assert_entity_allowed_for_vault(entity_type)
        if not plaintext:
            raise VaultCryptoError("Plaintext must not be empty.")

        org_str = _validate_aad_part("org_id", org_id)
        scope_str = _validate_aad_part("scope_id", scope_id)
        token_str = _validate_aad_part("token", token)
        aad = build_vault_aad(org_str, scope_str, token_str)
        enc_ctx = self._encryption_context(org_str, scope_str)

        generated = self._kms.generate_data_key(kms_key_id, enc_ctx)
        dek_buf = bytearray(generated.plaintext_dek)
        try:
            if len(dek_buf) != AES_256_KEY_BYTES:
                raise VaultCryptoError("KMS returned invalid DEK length.")
            nonce = os.urandom(NONCE_SIZE_BYTES)
            ciphertext = AESGCM(bytes(dek_buf)).encrypt(
                nonce, plaintext.encode("utf-8"), aad
            )
            return VaultCiphertextBundle(
                org_id=org_str,
                scope_id=scope_str,
                token=token_str,
                entity_type=allowed_entity,
                kms_key_id=generated.key_id,
                encrypted_dek=generated.encrypted_dek,
                nonce=nonce,
                ciphertext=ciphertext,
                algorithm=CIPHER_ALGORITHM,
                kms_provider=self._kms.provider_name,
            )
        finally:
            _zero_bytearray(dek_buf)

    def decrypt(
        self,
        *,
        bundle: VaultCiphertextBundle,
        org_id: str | UUID,
        scope_id: str | UUID,
        token: str,
    ) -> str:
        """Decrypt bundle only if org_id, scope_id, token AAD, and KMS context match."""
        assert_entity_allowed_for_vault(bundle.entity_type)
        if len(bundle.nonce) != NONCE_SIZE_BYTES:
            raise VaultCryptoError("Invalid AES-GCM nonce length; expected 96 bits.")

        org_str = _validate_aad_part("org_id", org_id)
        scope_str = _validate_aad_part("scope_id", scope_id)
        token_str = _validate_aad_part("token", token)
        aad = build_vault_aad(org_str, scope_str, token_str)
        enc_ctx = self._encryption_context(org_str, scope_str)

        raw_dek = self._kms.decrypt_data_key(
            bundle.encrypted_dek,
            bundle.kms_key_id,
            enc_ctx,
        )
        dek_buf = bytearray(raw_dek)
        try:
            if len(dek_buf) != AES_256_KEY_BYTES:
                raise VaultCryptoError("Unwrapped DEK has invalid key length.")
            plaintext_bytes = AESGCM(bytes(dek_buf)).decrypt(
                bundle.nonce, bundle.ciphertext, aad
            )
            return plaintext_bytes.decode("utf-8")
        except InvalidTag as exc:
            raise VaultCryptoError(
                "Vault ciphertext authentication failed (AAD or ciphertext mismatch).",
                code="VAULT_AAD_MISMATCH",
                status_code=400,
            ) from exc
        finally:
            _zero_bytearray(dek_buf)

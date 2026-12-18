"""KMS provider abstractions: AWS KMS Mumbai (ap-south-1) and deterministic local test KMS."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import boto3  # type: ignore[import-untyped]
from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.vault.exceptions import KmsProviderError

INDIA_PRIMARY_KMS_REGION = "ap-south-1"
_LOCAL_KMS_HEADER = b"LKMS1"
_WRAP_NONCE_BYTES = 12
_DEK_BYTES = 32


@dataclass(frozen=True, slots=True)
class GeneratedDataKey:
    """Result of KMS GenerateDataKey containing plaintext and KMS-wrapped DEK."""

    key_id: str
    plaintext_dek: bytes
    encrypted_dek: bytes


@runtime_checkable
class KMSProvider(Protocol):
    """Protocol for KMS Key-Encryption-Key (KEK) envelope providers."""

    provider_name: str
    region: str

    def generate_data_key(
        self,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> GeneratedDataKey: ...

    def decrypt_data_key(
        self,
        encrypted_dek: bytes,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> bytes: ...

    def health_check(self, key_id: str | None = None) -> bool: ...


def _canonical_context_bytes(encryption_context: Mapping[str, str]) -> bytes:
    normalized = {str(k): str(v) for k, v in sorted(encryption_context.items())}
    return json.dumps(normalized, separators=(",", ":"), sort_keys=True).encode("utf-8")


class LocalDeterministicTestKMSProvider:
    """Offline deterministic KMS provider for unit/integration testing.

    Derives key-encryption keys deterministically from ``master_secret``, ``key_id``,
    and the KMS ``encryption_context`` so ciphertext unwrapping enforces strict
    tenant/scope context binding without external AWS network calls.
    """

    provider_name = "local-deterministic-test"

    def __init__(
        self,
        master_secret: bytes | None = None,
        *,
        region: str = INDIA_PRIMARY_KMS_REGION,
        deterministic_dek: bool = False,
    ) -> None:
        if master_secret is None:
            master_secret = hashlib.sha256(b"cleargate-local-test-kms-master-v1").digest()
        if len(master_secret) < 32:
            raise KmsProviderError(
                "Local KMS master_secret must be at least 32 bytes.",
                code="VAULT_KMS_CONFIG_ERROR",
                status_code=500,
            )
        self._master_secret = master_secret
        self.region = region
        self._deterministic_dek = deterministic_dek
        self._counter = 0

    def _derive_kek(self, key_id: str, context_bytes: bytes) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=key_id.encode("utf-8"),
            info=b"cleargate-local-kms-kek:" + context_bytes,
        )
        return hkdf.derive(self._master_secret)

    def generate_data_key(
        self,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> GeneratedDataKey:
        if not key_id or not key_id.strip():
            raise KmsProviderError(
                "KMS key_id must be a non-empty string.",
                code="VAULT_KMS_INVALID_KEY",
                status_code=400,
            )
        context_bytes = _canonical_context_bytes(encryption_context)
        kek = self._derive_kek(key_id, context_bytes)

        if self._deterministic_dek:
            self._counter += 1
            counter_bytes = self._counter.to_bytes(8, "big")
            plaintext_dek = hmac.new(
                self._master_secret,
                b"dek:" + key_id.encode("utf-8") + b":" + context_bytes + b":" + counter_bytes,
                hashlib.sha256,
            ).digest()
            wrap_nonce = hmac.new(
                kek,
                b"nonce:" + counter_bytes,
                hashlib.sha256,
            ).digest()[:_WRAP_NONCE_BYTES]
        else:
            plaintext_dek = os.urandom(_DEK_BYTES)
            wrap_nonce = os.urandom(_WRAP_NONCE_BYTES)

        wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, plaintext_dek, context_bytes)
        encrypted_dek = _LOCAL_KMS_HEADER + wrap_nonce + wrapped_dek
        return GeneratedDataKey(
            key_id=key_id,
            plaintext_dek=plaintext_dek,
            encrypted_dek=encrypted_dek,
        )

    def decrypt_data_key(
        self,
        encrypted_dek: bytes,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> bytes:
        min_len = len(_LOCAL_KMS_HEADER) + _WRAP_NONCE_BYTES + 16
        if len(encrypted_dek) < min_len or not encrypted_dek.startswith(_LOCAL_KMS_HEADER):
            raise KmsProviderError(
                "Malformed encrypted DEK envelope.",
                code="VAULT_KMS_DECRYPT_FAILED",
                status_code=400,
            )
        wrap_nonce = encrypted_dek[
            len(_LOCAL_KMS_HEADER) : len(_LOCAL_KMS_HEADER) + _WRAP_NONCE_BYTES
        ]
        wrapped_dek = encrypted_dek[len(_LOCAL_KMS_HEADER) + _WRAP_NONCE_BYTES :]
        context_bytes = _canonical_context_bytes(encryption_context)
        kek = self._derive_kek(key_id, context_bytes)
        try:
            dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, context_bytes)
        except InvalidTag as exc:
            raise KmsProviderError(
                "KMS decryption failed: key_id or encryption context mismatch.",
                code="VAULT_KMS_DECRYPT_FAILED",
                status_code=400,
            ) from exc
        if len(dek) != _DEK_BYTES:
            raise KmsProviderError(
                "Unwrapped DEK length is invalid.",
                code="VAULT_KMS_DECRYPT_FAILED",
                status_code=400,
            )
        return dek

    def health_check(self, key_id: str | None = None) -> bool:
        return True


class AwsKmsMumbaiProvider:
    """AWS KMS adapter pinned to Mumbai (ap-south-1) for India data residency."""

    provider_name = "aws-kms-mumbai"

    def __init__(
        self,
        *,
        region_name: str = INDIA_PRIMARY_KMS_REGION,
        endpoint_url: str | None = None,
        kms_client: Any | None = None,
        allow_non_mumbai: bool = False,
    ) -> None:
        if not allow_non_mumbai and region_name != INDIA_PRIMARY_KMS_REGION:
            raise KmsProviderError(
                f"India residency violation: AWS KMS region must be {INDIA_PRIMARY_KMS_REGION}.",
                code="VAULT_KMS_RESIDENCY_VIOLATION",
                status_code=500,
                details={"region_name": region_name},
            )
        self.region = region_name
        if kms_client is not None:
            self._client = kms_client
        else:
            kwargs: dict[str, Any] = {"region_name": region_name}
            if endpoint_url:
                kwargs["endpoint_url"] = endpoint_url
            self._client = boto3.client("kms", **kwargs)

    def generate_data_key(
        self,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> GeneratedDataKey:
        if not key_id or not key_id.strip():
            raise KmsProviderError(
                "KMS key_id must be a non-empty string.",
                code="VAULT_KMS_INVALID_KEY",
                status_code=400,
            )
        try:
            resp = self._client.generate_data_key(
                KeyId=key_id,
                KeySpec="AES_256",
                EncryptionContext={str(k): str(v) for k, v in encryption_context.items()},
            )
        except (BotoCoreError, ClientError) as exc:
            raise KmsProviderError(
                "AWS KMS generate_data_key failed.",
                code="VAULT_KMS_UNAVAILABLE",
                status_code=503,
            ) from exc

        plaintext = resp.get("Plaintext")
        ciphertext_blob = resp.get("CiphertextBlob")
        resolved_key_id = str(resp.get("KeyId") or key_id)
        if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(
            ciphertext_blob, (bytes, bytearray)
        ):
            raise KmsProviderError(
                "AWS KMS returned invalid data key payload.",
                code="VAULT_KMS_UNAVAILABLE",
                status_code=503,
            )
        return GeneratedDataKey(
            key_id=resolved_key_id,
            plaintext_dek=bytes(plaintext),
            encrypted_dek=bytes(ciphertext_blob),
        )

    def decrypt_data_key(
        self,
        encrypted_dek: bytes,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> bytes:
        try:
            resp = self._client.decrypt(
                CiphertextBlob=encrypted_dek,
                KeyId=key_id,
                EncryptionContext={str(k): str(v) for k, v in encryption_context.items()},
            )
        except ClientError as exc:
            error_code = str(exc.response.get("Error", {}).get("Code", ""))
            if error_code in {"InvalidCiphertextException", "IncorrectKeyException"}:
                raise KmsProviderError(
                    "AWS KMS rejected ciphertext or encryption context.",
                    code="VAULT_KMS_DECRYPT_FAILED",
                    status_code=400,
                ) from exc
            raise KmsProviderError(
                "AWS KMS decrypt failed.",
                code="VAULT_KMS_UNAVAILABLE",
                status_code=503,
            ) from exc
        except BotoCoreError as exc:
            raise KmsProviderError(
                "AWS KMS decrypt failed.",
                code="VAULT_KMS_UNAVAILABLE",
                status_code=503,
            ) from exc

        plaintext = resp.get("Plaintext")
        if not isinstance(plaintext, (bytes, bytearray)) or len(plaintext) != _DEK_BYTES:
            raise KmsProviderError(
                "AWS KMS returned invalid plaintext DEK.",
                code="VAULT_KMS_DECRYPT_FAILED",
                status_code=400,
            )
        return bytes(plaintext)

    def health_check(self, key_id: str | None = None) -> bool:
        if not key_id:
            return True
        try:
            resp = self._client.describe_key(KeyId=key_id)
            meta = resp.get("KeyMetadata", {})
            return bool(meta.get("Enabled", False))
        except (BotoCoreError, ClientError):
            return False

"""KMS envelope encryption vault package."""

from app.vault.crypto import (
    BLOCKED_ENTITY_TYPES,
    CIPHER_ALGORITHM,
    NONCE_SIZE_BYTES,
    EnvelopeCipher,
    VaultCiphertextBundle,
    assert_entity_allowed_for_vault,
    build_vault_aad,
)
from app.vault.exceptions import (
    KmsProviderError,
    VaultCryptoError,
    VaultError,
    VaultForbiddenEntityError,
    VaultPermissionError,
)
from app.vault.providers import (
    INDIA_PRIMARY_KMS_REGION,
    AwsKmsMumbaiProvider,
    GeneratedDataKey,
    KMSProvider,
    LocalDeterministicTestKMSProvider,
)
from app.vault.service import (
    VAULT_PSEUDONYMIZE_PERM,
    VAULT_RESTORE_PERM,
    InMemoryVaultRepository,
    VaultActor,
    VaultRepository,
    VaultService,
)

__all__ = [
    "BLOCKED_ENTITY_TYPES",
    "CIPHER_ALGORITHM",
    "INDIA_PRIMARY_KMS_REGION",
    "NONCE_SIZE_BYTES",
    "VAULT_PSEUDONYMIZE_PERM",
    "VAULT_RESTORE_PERM",
    "AwsKmsMumbaiProvider",
    "EnvelopeCipher",
    "GeneratedDataKey",
    "InMemoryVaultRepository",
    "KMSProvider",
    "KmsProviderError",
    "LocalDeterministicTestKMSProvider",
    "VaultActor",
    "VaultCiphertextBundle",
    "VaultCryptoError",
    "VaultError",
    "VaultForbiddenEntityError",
    "VaultPermissionError",
    "VaultRepository",
    "VaultService",
    "assert_entity_allowed_for_vault",
    "build_vault_aad",
]

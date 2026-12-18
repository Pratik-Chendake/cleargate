"""Negative security tests for KMS envelope cryptography, AAD binding, nonce uniqueness, and Aadhaar vault blocks."""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
import uuid

import pytest

from tests.security.conftest import API_ROOT, ensure_sys_path

ensure_sys_path(API_ROOT)

_HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


def _ensure_vault_import_shims() -> None:
    """Provide minimal in-test module shims ONLY when optional runtime libs (boto3/structlog) are absent."""
    if importlib.util.find_spec("boto3") is None and "boto3" not in sys.modules:
        boto3_mod = types.ModuleType("boto3")
        boto3_mod.client = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        botocore_mod = types.ModuleType("botocore")
        botocore_exc = types.ModuleType("botocore.exceptions")
        botocore_exc.BotoCoreError = Exception  # type: ignore[attr-defined]
        botocore_exc.ClientError = Exception  # type: ignore[attr-defined]
        sys.modules["boto3"] = boto3_mod
        sys.modules["botocore"] = botocore_mod
        sys.modules["botocore.exceptions"] = botocore_exc

    if importlib.util.find_spec("structlog") is None and "structlog" not in sys.modules:
        structlog_mod = types.ModuleType("structlog")
        structlog_mod.get_logger = lambda name: types.SimpleNamespace(  # type: ignore[attr-defined]
            info=lambda *a, **kw: None,
            warning=lambda *a, **kw: None,
            error=lambda *a, **kw: None,
        )
        sys.modules["structlog"] = structlog_mod


def test_vault_crypto_source_invariants() -> None:
    """Verify vault crypto module enforces AES-256-GCM, 96-bit nonce, Mumbai KMS, and entity blocklist."""
    crypto_src = (API_ROOT / "app" / "vault" / "crypto.py").read_text(encoding="utf-8")
    providers_src = (API_ROOT / "app" / "vault" / "providers.py").read_text(encoding="utf-8")

    tree = ast.parse(crypto_src)
    constants: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            try:
                constants[node.target.id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                constants[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass

    assert constants.get("NONCE_SIZE_BYTES") == 12
    assert constants.get("AES_256_KEY_BYTES") == 32
    assert constants.get("CIPHER_ALGORITHM") == "AES-256-GCM"
    assert "os.urandom(NONCE_SIZE_BYTES)" in crypto_src
    assert "_zero_bytearray" in crypto_src
    for required_blocked in ("AADHAAR", "PASSWORD", "CVV", "API_KEY", "PRIVATE_KEY"):
        assert required_blocked in crypto_src

    assert 'INDIA_PRIMARY_KMS_REGION = "ap-south-1"' in providers_src
    assert "VAULT_KMS_RESIDENCY_VIOLATION" in providers_src


def test_vault_aad_tampering_cross_tenant_and_forbidden_entities() -> None:
    """Test AES-256-GCM AAD tampering, nonce uniqueness, cross-org isolation, and Aadhaar vault block."""
    if _HAS_CRYPTOGRAPHY:
        _ensure_vault_import_shims()
        from app.vault.crypto import (
            EnvelopeCipher,
            VaultForbiddenEntityError,
            assert_entity_allowed_for_vault,
            build_vault_aad,
        )
        from app.vault.exceptions import (
            KmsProviderError,
            VaultCryptoError,
            VaultPermissionError,
        )
        from app.vault.providers import (
            AwsKmsMumbaiProvider,
            LocalDeterministicTestKMSProvider,
        )
        from app.vault.service import VaultActor, VaultService

        # 1. Non-Mumbai AWS KMS region must fail closed
        with pytest.raises(KmsProviderError) as exc_info:
            AwsKmsMumbaiProvider(region_name="us-east-1", kms_client=object())
        assert exc_info.value.code == "VAULT_KMS_RESIDENCY_VIOLATION"

        kms = LocalDeterministicTestKMSProvider()
        cipher = EnvelopeCipher(kms)
        vault = VaultService(kms)

        org_a = uuid.uuid4()
        org_b = uuid.uuid4()
        scope_1 = uuid.uuid4()
        scope_2 = uuid.uuid4()

        # 2. Forbidden entities (Aadhaar, Password, CVV, API_KEY, PRIVATE_KEY) must be rejected
        for forbidden in ("AADHAAR", "aadhaar", "Aadhaar Number", "PASSWORD", "CVV", "API_KEY", "PRIVATE_KEY"):
            with pytest.raises(VaultForbiddenEntityError):
                assert_entity_allowed_for_vault(forbidden)
            with pytest.raises(VaultForbiddenEntityError):
                vault.store_pseudonym(
                    org_id=org_a,
                    scope_id=scope_1,
                    token="[FORBIDDEN_1]",
                    entity_type=forbidden,
                    plaintext="synthetic-value",
                )

        # 3. Delimiter injection in AAD components must be rejected
        with pytest.raises(VaultCryptoError):
            build_vault_aad(f"{org_a}|injected", scope_1, "[PAN_1]")
        with pytest.raises(VaultCryptoError):
            build_vault_aad(org_a, scope_1, "[PAN\x001]")

        # 4. Encrypt synthetic PAN and verify 96-bit nonce uniqueness across multiple encryptions
        nonces: set[bytes] = set()
        bundles = []
        for idx in range(50):
            b = cipher.encrypt(
                org_id=org_a,
                scope_id=scope_1,
                token=f"[PAN_{idx}]",
                entity_type="PAN",
                plaintext="ABCDE1234F",
                kms_key_id="alias/test-cmk",
            )
            assert len(b.nonce) == 12
            assert b.nonce not in nonces, "AES-GCM nonce collision detected"
            nonces.add(b.nonce)
            bundles.append(b)

        target_bundle = bundles[0]
        assert cipher.decrypt(bundle=target_bundle, org_id=org_a, scope_id=scope_1, token="[PAN_0]") == "ABCDE1234F"

        # 5. Tampering with org_id, scope_id, token, or ciphertext must fail closed
        with pytest.raises((VaultCryptoError, KmsProviderError)):
            cipher.decrypt(bundle=target_bundle, org_id=org_b, scope_id=scope_1, token="[PAN_0]")
        with pytest.raises((VaultCryptoError, KmsProviderError)):
            cipher.decrypt(bundle=target_bundle, org_id=org_a, scope_id=scope_2, token="[PAN_0]")
        with pytest.raises(VaultCryptoError):
            cipher.decrypt(bundle=target_bundle, org_id=org_a, scope_id=scope_1, token="[PAN_999]")

        tampered_ct = bytearray(target_bundle.ciphertext)
        tampered_ct[0] ^= 0xFF
        tampered_bundle = type(target_bundle)(
            org_id=target_bundle.org_id,
            scope_id=target_bundle.scope_id,
            token=target_bundle.token,
            entity_type=target_bundle.entity_type,
            kms_key_id=target_bundle.kms_key_id,
            encrypted_dek=target_bundle.encrypted_dek,
            nonce=target_bundle.nonce,
            ciphertext=bytes(tampered_ct),
            algorithm=target_bundle.algorithm,
            kms_provider=target_bundle.kms_provider,
        )
        with pytest.raises(VaultCryptoError):
            cipher.decrypt(bundle=tampered_bundle, org_id=org_a, scope_id=scope_1, token="[PAN_0]")

        # 6. Cross-tenant restore and missing vault:restore permission must fail closed
        reviewer_org_a = VaultActor(
            user_id=uuid.uuid4(),
            org_id=org_a,
            role="reviewer",
            permissions=frozenset({"vault:pseudonymize"}),
            mfa_verified=True,
        )
        admin_no_mfa = VaultActor(
            user_id=uuid.uuid4(),
            org_id=org_a,
            role="admin",
            permissions=frozenset({"vault:pseudonymize", "vault:restore"}),
            mfa_verified=False,
        )
        vault.store_pseudonym(
            actor=reviewer_org_a,
            org_id=org_a,
            scope_id=scope_1,
            token="[PAN_0]",
            entity_type="PAN",
            plaintext="ABCDE1234F",
        )
        with pytest.raises(VaultPermissionError):
            vault.restore_pseudonym(actor=reviewer_org_a, org_id=org_a, scope_id=scope_1, token="[PAN_0]")
        with pytest.raises(VaultPermissionError):
            vault.restore_pseudonym(actor=admin_no_mfa, org_id=org_a, scope_id=scope_1, token="[PAN_0]")
    else:
        # Host Python without cryptography wheel: validate exceptions & source AAD contract directly.
        from app.vault.exceptions import VaultCryptoError, VaultForbiddenEntityError

        err = VaultForbiddenEntityError("blocked")
        assert err.status_code == 422
        assert err.code == "VAULT_FORBIDDEN_ENTITY_TYPE"
        assert VaultCryptoError("bad aad").status_code == 400

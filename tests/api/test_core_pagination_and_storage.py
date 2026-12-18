"""Unit tests for keyset pagination, policy precedence, ReDoS guard, storage prefixing, and audit hash chain."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from app.audit.service import AuditService, InMemoryAuditRepository
from app.core.config import Settings
from app.core.errors import ForbiddenError, ValidationAppError
from app.core.pagination import decode_cursor, paginate_keyset
from app.policies.engine import EntityPolicyInput, PolicyEngine
from app.policies.regex_validator import validate_safe_regex
from app.policies.schemas import PolicyResponse, PolicyRuleSchema
from app.storage.service import (
    InMemoryStorageBackend,
    StorageService,
    verify_magic_bytes,
)


def test_keyset_pagination_roundtrip_and_invalid_cursor() -> None:
    now = datetime(2026, 12, 18, 0, 0, tzinfo=UTC)
    items = [(f"item-{i}", now, str(uuid.UUID(int=100 - i))) for i in range(5)]
    page1, cursor1 = paginate_keyset(items, cursor=None, limit=2, key_fn=lambda x: (x[1], x[2]))
    assert len(page1) == 2
    assert cursor1 is not None

    decoded = decode_cursor(cursor1)
    assert decoded.id == page1[-1][2]

    page2, cursor2 = paginate_keyset(items, cursor=cursor1, limit=2, key_fn=lambda x: (x[1], x[2]))
    assert len(page2) == 2
    assert page2[0][0] != page1[0][0]
    assert cursor2 is not None

    page3, cursor3 = paginate_keyset(items, cursor=cursor2, limit=2, key_fn=lambda x: (x[1], x[2]))
    assert len(page3) == 1
    assert cursor3 is None

    with pytest.raises(ValidationAppError):
        decode_cursor("not-valid-base64!")


def test_policy_precedence_and_redos_validator() -> None:
    engine = PolicyEngine()
    now = datetime(2026, 12, 18, tzinfo=UTC)
    policy = PolicyResponse(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        name="Precedence Check",
        version=1,
        description="",
        compliance_profile="CUSTOM",
        default_action="ALLOW",
        rules=[
            PolicyRuleSchema(entity_type="PAN", action="PSEUDONYMIZE", min_confidence=0.5),
            PolicyRuleSchema(entity_type="PAN", action="REDACT", min_confidence=0.8),
            PolicyRuleSchema(entity_type="API_KEY", action="BLOCK", min_confidence=0.5),
        ],
        created_at=now,
    )
    eval_res = engine.evaluate_document(
        policy=policy,
        entities=[
            EntityPolicyInput(entity_id="e1", entity_type="PAN", confidence=0.95, doc_category="kyc"),
            EntityPolicyInput(entity_id="e2", entity_type="API_KEY", confidence=0.9, doc_category="kyc"),
        ],
    )
    assert eval_res.resolutions["e1"].policy_action == "REDACT"
    assert eval_res.winning_action == "BLOCK"
    assert eval_res.gate_decision == "BLOCK"

    # ReDoS nested quantifier must be rejected
    with pytest.raises(ValidationAppError) as exc_info:
        validate_safe_regex(r"(a+)+$")
    assert exc_info.value.code == "UNSAFE_REGEX"
    validate_safe_regex(r"[A-Z]{5}[0-9]{4}[A-Z]")


def test_storage_org_prefix_isolation_and_magic_bytes() -> None:
    cfg = Settings(environment="dev", storage_backend="memory")
    storage = StorageService(InMemoryStorageBackend(signing_secret="secret"), cfg)
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()

    storage.put_internal_bytes(
        org_id=org_a,
        object_key=f"{org_a}/docs/sample.txt",
        data=b"hello",
        content_type="text/plain",
    )
    with pytest.raises(ForbiddenError):
        storage.validate_org_prefix(org_b, f"{org_a}/docs/sample.txt")
    with pytest.raises(ForbiddenError):
        storage.validate_org_prefix(org_a, f"{org_a}/../{org_b}/secret.txt")

    assert verify_magic_bytes(b"%PDF-1.4\n...", "application/pdf")
    assert not verify_magic_bytes(b"MZ\x90\x00", "application/pdf")


def test_audit_hash_chain_integrity() -> None:
    cfg = Settings(environment="dev", storage_backend="memory")
    storage = StorageService(InMemoryStorageBackend(signing_secret="secret"), cfg)
    repo = InMemoryAuditRepository()
    audit = AuditService(repo, storage)
    org_id = uuid.uuid4()
    actor = uuid.uuid4()

    audit.record_event(
        organization_id=org_id,
        actor_user_id=actor,
        event_type="DOC_UPLOADED",
        resource_type="document",
        resource_id=str(uuid.uuid4()),
        request_id="req-audit-1",
        metadata={"byte_size": 123},
    )
    audit.record_event(
        organization_id=org_id,
        actor_user_id=actor,
        event_type="DOC_SANITIZED",
        resource_type="document",
        resource_id=str(uuid.uuid4()),
        request_id="req-audit-2",
        metadata={"pages": 1},
    )
    verify_ok = audit.verify_chain(organization_id=org_id)
    assert verify_ok.valid is True
    assert verify_ok.checked_count == 2

"""Negative security tests verifying zero raw PII in logs, audit events, and API/worker contracts."""

from __future__ import annotations

import io
import json
import logging
import uuid

import yaml

from tests.security.conftest import API_ROOT, CONTRACTS_ROOT, ensure_sys_path

ensure_sys_path(API_ROOT)

from app.audit.schemas import AuditExportResponse
from app.audit.service import AuditService, InMemoryAuditRepository
from app.core.config import Settings
from app.core.logging import (
    _FallbackJsonLogger,
    bind_request_context,
    clear_request_context,
    pii_scrubber_processor,
    scrub_pii_string,
    scrub_pii_value,
)
from app.storage.service import InMemoryStorageBackend, StorageService


def _assert_zero_raw_pii(serialized: str, samples: dict[str, str]) -> None:
    for label, secret in samples.items():
        assert secret not in serialized, f"Raw synthetic PII ({label}) leaked into output: {serialized}"


def test_log_scrubber_removes_all_synthetic_indian_pii_and_secrets(
    synthetic_pii_samples: dict[str, str],
) -> None:
    """Every synthetic Aadhaar, PAN, GSTIN, mobile, email, JWT, and AWS key must be scrubbed."""
    joined = " | ".join(f"{k}={v}" for k, v in synthetic_pii_samples.items())
    scrubbed = scrub_pii_string(joined)
    _assert_zero_raw_pii(scrubbed, synthetic_pii_samples)

    # Nested dict with sensitive keys AND unstructured messages
    event_payload = {
        "event": f"Processed doc for {synthetic_pii_samples['email']} PAN {synthetic_pii_samples['pan']}",
        "aadhaar": synthetic_pii_samples["aadhaar_spaced"],
        "password": "SuperSecretPassword123!",
        "api_key": "sk_live_synthetic_999999999999",
        "nested": [
            {
                "note": f"Call {synthetic_pii_samples['mobile']} token {synthetic_pii_samples['jwt']}",
                "raw_text": "Should never appear",
                "gstin_inline": synthetic_pii_samples["gstin"],
            }
        ],
    }
    cleaned = pii_scrubber_processor(None, "info", event_payload)
    serialized = json.dumps(cleaned)
    _assert_zero_raw_pii(serialized, synthetic_pii_samples)
    assert "SuperSecretPassword123!" not in serialized
    assert "sk_live_synthetic_999999999999" not in serialized
    assert "Should never appear" not in serialized
    assert cleaned["aadhaar"] == "[REDACTED]"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"][0]["raw_text"] == "[REDACTED]"


def test_json_logger_emits_zero_pii_to_stream(
    synthetic_pii_samples: dict[str, str],
) -> None:
    """End-to-end JSON logger capture must emit zero raw PII onto stdout/streams."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    test_logger = logging.getLogger("cleargate.security.test_logger")
    test_logger.handlers = [handler]
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False

    bind_request_context(
        request_id="req-zero-pii-001",
        org_id="11111111-1111-4111-8111-111111111111",
        actor_id="22222222-2222-4222-8222-222222222222",
    )
    try:
        json_logger = _FallbackJsonLogger("cleargate.security.test_logger")
        json_logger.info(
            "document_scanned",
            detail=f"Aadhaar {synthetic_pii_samples['aadhaar_spaced']} PAN {synthetic_pii_samples['pan']}",
            email=synthetic_pii_samples["email"],
            token=synthetic_pii_samples["jwt"],
        )
    finally:
        clear_request_context()

    emitted = stream.getvalue()
    assert emitted.strip(), "Logger produced no output"
    parsed = json.loads(emitted.strip())
    assert parsed["request_id"] == "req-zero-pii-001"
    _assert_zero_raw_pii(emitted, synthetic_pii_samples)


def test_audit_service_scrubs_metadata_and_detects_tampering(
    synthetic_pii_samples: dict[str, str],
) -> None:
    """AuditService must scrub raw PII before hash chaining and detect single-field tampering."""
    repo = InMemoryAuditRepository()
    storage = StorageService(backend=InMemoryStorageBackend(), settings=Settings())
    audit = AuditService(repo=repo, storage=storage)
    org_id = uuid.uuid4()
    actor_id = uuid.uuid4()

    event = audit.record_event(
        organization_id=org_id,
        event_type="DOCUMENT_ENTITY_REVIEWED",
        actor_user_id=actor_id,
        resource_type="document",
        resource_id=str(uuid.uuid4()),
        request_id="req-audit-1",
        metadata={
            "pan": synthetic_pii_samples["pan"],
            "summary": f"User {synthetic_pii_samples['email']} Aadhaar {synthetic_pii_samples['aadhaar_spaced']}",
            "action": "MASK_LAST4",
        },
    )
    serialized = event.model_dump_json()
    _assert_zero_raw_pii(serialized, synthetic_pii_samples)
    assert audit.verify_chain(org_id).valid is True

    # Tamper with event metadata and confirm hash-chain check fails closed.
    repo._tamper_for_test(org_id, 0, event_type="TAMPERED_EVENT")
    verification = audit.verify_chain(org_id)
    assert verification.valid is False
    assert verification.broken_at_seq == 1

    # Confirm AuditExportResponse type is bound and valid
    assert AuditExportResponse is not None


def test_contracts_forbid_raw_pii_fields_in_entity_responses() -> None:
    """Frozen OpenAPI and worker JSON schemas must expose masked_preview/value_hmac, never raw text."""
    openapi = yaml.safe_load((CONTRACTS_ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    entity_props = openapi["components"]["schemas"]["EntityItem"]["properties"]
    assert "masked_preview" in entity_props
    for forbidden in ("raw_text", "raw_value", "plaintext", "aadhaar_number"):
        assert forbidden not in entity_props

    worker_schemas = json.loads((CONTRACTS_ROOT / "worker_schemas.json").read_text(encoding="utf-8"))
    candidate_props = worker_schemas["$defs"]["DetectedEntityCandidate"]["properties"]
    assert "masked_preview" in candidate_props
    assert "value_hmac" in candidate_props
    for forbidden in ("raw_text", "raw_value", "plaintext", "text"):
        assert forbidden not in candidate_props


def test_scrub_pii_value_handles_deep_nested_tuples_and_dicts(
    synthetic_pii_samples: dict[str, str],
) -> None:
    """Deeply nested tuples/lists/dicts and GSTIN-before-PAN ordering must scrub cleanly."""
    scrubbed_gstin = scrub_pii_value({"msg": "GSTIN 27ABCDE1234F1Z5 and 09876543210"})
    assert scrubbed_gstin["msg"] == "GSTIN [PII_SCRUBBED:GSTIN] and [PII_SCRUBBED:MOBILE_IN]"

    payload = ({"pan_holder": synthetic_pii_samples["pan"], "aws": synthetic_pii_samples["aws_key"]},)
    result = scrub_pii_value(payload)
    _assert_zero_raw_pii(json.dumps(result), synthetic_pii_samples)

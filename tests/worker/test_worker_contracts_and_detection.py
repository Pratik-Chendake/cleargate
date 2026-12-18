"""Worker JSON contract validation & Indian PII Tier-0/classifier unit tests."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

from app.classifier.pipeline import DetectionPipeline, DetectionPolicyConfig
from app.detection.models import EntityType, RawDetectionMatch
from app.detection.tier0_validators import (
    mask_aadhaar,
    validate_aadhaar,
    validate_gstin,
    validate_pan,
)
from app.schemas.contracts import (
    BBoxNormalized,
    DetectedEntityCandidate,
    NormalizedDocument,
    RedactionAction,
    RedactionDecision,
    RedactionOutput,
    SpanSource,
    TextSpan,
    VerificationReport,
)

from scripts.generate_golden_corpus import SyntheticIdentityFactory

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_SCHEMA = json.loads(
    (REPO_ROOT / "contracts" / "worker_schemas.json").read_text(encoding="utf-8")
)


def _validate_against_def(def_name: str, payload: dict) -> None:
    """Validate payload against frozen JSON schema $defs without requiring jsonschema pkg."""
    defn = WORKER_SCHEMA["$defs"][def_name]
    required = set(defn.get("required", []))
    props = defn.get("properties", {})
    assert required.issubset(payload.keys()), f"{def_name} missing required: {required - payload.keys()}"
    if defn.get("additionalProperties") is False:
        extra = set(payload.keys()) - set(props.keys())
        assert not extra, f"{def_name} unexpected keys: {extra}"
    for key, prop_schema in props.items():
        if key not in payload:
            continue
        val = payload[key]
        if "enum" in prop_schema:
            assert val in prop_schema["enum"], f"{def_name}.{key}={val!r} not in {prop_schema['enum']}"
        if "pattern" in prop_schema and isinstance(val, str):
            assert re.match(prop_schema["pattern"], val), f"{def_name}.{key} failed pattern"
        if "minimum" in prop_schema and isinstance(val, (int, float)):
            assert val >= prop_schema["minimum"]
        if "maximum" in prop_schema and isinstance(val, (int, float)):
            assert val <= prop_schema["maximum"]
        if prop_schema.get("$ref") == "#/$defs/BBoxNormalized":
            _validate_against_def("BBoxNormalized", val)
        elif prop_schema.get("$ref") == "#/$defs/VerificationReport":
            _validate_against_def("VerificationReport", val)


def test_worker_pydantic_models_match_frozen_json_schema() -> None:
    bbox = BBoxNormalized(x0=0.1, y0=0.2, x1=0.5, y1=0.4)
    _validate_against_def("BBoxNormalized", bbox.model_dump())

    span = TextSpan(
        page_number=1,
        text="PAN: ABCDE1234F",
        char_start=0,
        char_end=15,
        bbox=bbox,
        source=SpanSource.NATIVE_PDF,
        confidence=0.99,
    )
    _validate_against_def("TextSpan", span.model_dump(mode="json"))

    doc = NormalizedDocument(
        document_id="doc-1",
        mime_type="application/pdf",
        page_count=1,
        full_text="PAN: ABCDE1234F",
        spans=[span],
        hidden_layers_found=[],
    )
    _validate_against_def("NormalizedDocument", doc.model_dump(mode="json"))

    cand = DetectedEntityCandidate(
        entity_type="PAN",
        detector_source="tier0_pan_regex",
        confidence=0.95,
        page_number=1,
        char_start=5,
        char_end=15,
        bbox=bbox,
        masked_preview="XXXXXX234F",
        value_hmac="a" * 64,
        recommended_action=RedactionAction.REDACT,
        requires_human_attention=False,
    )
    _validate_against_def("DetectedEntityCandidate", cand.model_dump(mode="json"))

    decision = RedactionDecision(
        entity_id="ent-1",
        page_number=1,
        bbox=bbox,
        entity_type="PAN",
        action=RedactionAction.REDACT,
        masked_replacement=None,
        label_text="[REDACTED-PAN]",
        is_manual_box=False,
    )
    _validate_against_def("RedactionDecision", decision.model_dump(mode="json"))

    ver = VerificationReport(
        passed=True,
        residual_matches=0,
        metadata_stripped=True,
        hidden_layers_stripped=True,
        ocr_recheck_passed=True,
        errors=[],
    )
    _validate_against_def("VerificationReport", ver.model_dump(mode="json"))

    out = RedactionOutput(
        output_path="/tmp/out.pdf",
        output_sha256="b" * 64,
        pages_rasterized=[1],
        entity_counts={"PAN": 1},
        verification=ver,
    )
    _validate_against_def("RedactionOutput", out.model_dump(mode="json"))


def test_tier0_verhoeff_gstin_pan_and_utr_suppression() -> None:
    idf = SyntheticIdentityFactory(random.Random(123))
    aadhaar_str, expected_mask = idf.aadhaar(formatted=True)
    aadhaar_digits = aadhaar_str.replace(" ", "")
    flipped = aadhaar_digits[:-1] + str((int(aadhaar_digits[-1]) + 1) % 10)
    pan = idf.pan("P")
    gstin = idf.gstin(pan_val=pan)
    utr_12 = idf.fake_utr_lookalike()

    assert validate_aadhaar(aadhaar_str)
    assert not validate_aadhaar(flipped)
    assert not validate_aadhaar("1" + aadhaar_digits[1:])
    assert mask_aadhaar(aadhaar_str) == expected_mask
    assert validate_pan(pan)
    assert not validate_pan("ABCZ12345F")
    assert validate_gstin(gstin)

    # Devanagari mobile + Verhoeff Aadhaar + UTR suppression
    dev_mobile = idf.mobile("devanagari")
    text = (
        f"Aadhaar: {aadhaar_str}\n"
        f"IMPS UTR Ref No: {utr_12}\n"
        f"Supplier GSTIN: {gstin}\n"
        f"Mobile: {dev_mobile}\n"
    )
    pipe = DetectionPipeline(
        hmac_key=b"test-key",
        config=DetectionPolicyConfig(aadhaar_mode="mask_last4"),
    )
    result = pipe.detect_text(text, document_id="unit-tier0")
    types = [c.entity_type for c in result.candidates]
    assert types.count(EntityType.AADHAAR.value) == 1
    assert EntityType.GSTIN.value in types
    assert EntityType.IN_MOBILE.value in types

    # Ensure raw Aadhaar/GSTIN never appear in repr or candidate payloads
    for cand in result.candidates:
        assert aadhaar_str not in cand.masked_preview
        assert aadhaar_digits not in cand.masked_preview
        assert gstin not in cand.masked_preview

    # Ensure RawDetectionMatch.__repr__ never leaks raw_value
    raw_match = RawDetectionMatch(
        entity_type="AADHAAR",
        detector_source="tier0_aadhaar_verhoeff",
        char_start=0,
        char_end=14,
        confidence=0.96,
        raw_value=aadhaar_str,
        canonical_value=aadhaar_digits,
    )
    assert aadhaar_str not in repr(raw_match)
    assert aadhaar_digits not in repr(raw_match)

    # Ensure PSEUDONYMIZE override on AADHAAR is blocked
    pipe_override = DetectionPipeline(
        hmac_key=b"test-key",
        config=DetectionPolicyConfig(action_overrides={"AADHAAR": "PSEUDONYMIZE"}),
    )
    res_override = pipe_override.detect_text(f"Aadhaar: {aadhaar_str}")
    assert res_override.candidates[0].recommended_action != RedactionAction.PSEUDONYMIZE

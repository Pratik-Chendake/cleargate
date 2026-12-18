"""Tests for deterministic synthetic golden corpus generation (100 & 300 docs)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scripts.generate_golden_corpus import (
    generate_corpus,
    gstin_check_char,
    luhn_check_digit,
    verhoeff_is_valid,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SPIKE_100_DIR = REPO_ROOT / "fixtures" / "synthetic" / "spike_100"


def test_spike_100_manifest_exists_and_matches_hashes() -> None:
    manifest_path = SPIKE_100_DIR / "manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["total_docs"] == 100
    assert manifest["negative_control_ratio"] == 0.25
    assert manifest["archetype_counts"] == {
        "gst_invoice": 15,
        "kyc_packet": 15,
        "multi_column_cv": 15,
        "hidden_leak_doc": 15,
        "tabular_risk": 15,
        "negative_control": 25,
    }

    for doc in manifest["documents"]:
        fpath = SPIKE_100_DIR / doc["relative_path"]
        assert fpath.is_file()
        assert hashlib.sha256(fpath.read_bytes()).hexdigest() == doc["sha256"]

        for ent in doc["expected_entities"]:
            if ent["entity_type"] == "AADHAAR":
                digits = ent["value"].replace(" ", "")
                assert len(digits) == 12 and digits[0] in "23456789"
                assert verhoeff_is_valid(digits)
                assert ent["masked_expected"] == f"XXXX XXXX {digits[8:12]}"
            elif ent["entity_type"] == "GSTIN":
                g = ent["value"]
                assert len(g) == 15 and g[-1] == gstin_check_char(g[:14])
            elif ent["entity_type"] == "CREDIT_CARD":
                cc = ent["value"].replace(" ", "")
                assert cc[-1] == luhn_check_digit(cc[:-1])

        for la in doc["planted_lookalikes"]:
            if la["lookalike_type"] == "UTR_12DIGIT":
                assert len(la["value"]) == 12
                assert not verhoeff_is_valid(la["value"])


def test_generator_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    out_a = tmp_path / "a" / "corpus"
    out_b = tmp_path / "b" / "corpus"

    man_a = generate_corpus(output_dir=out_a, count=24, seed=998877)
    man_b = generate_corpus(output_dir=out_b, count=24, seed=998877)

    assert man_a == man_b
    assert (out_a / "manifest.json").read_bytes() == (out_b / "manifest.json").read_bytes()


def test_configurable_300_doc_corpus_distribution(tmp_path: Path) -> None:
    out_300 = tmp_path / "golden_300"
    manifest = generate_corpus(output_dir=out_300, count=300, seed=20261218)

    assert manifest["total_docs"] == 300
    assert manifest["negative_control_ratio"] == 0.25
    assert manifest["archetype_counts"] == {
        "gst_invoice": 45,
        "kyc_packet": 45,
        "multi_column_cv": 45,
        "hidden_leak_doc": 45,
        "tabular_risk": 45,
        "negative_control": 75,
    }
    assert len(manifest["documents"]) == 300

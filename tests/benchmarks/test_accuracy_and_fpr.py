"""Pytest benchmark assertions for golden corpus accuracy, FPR, and zero-PII guarantees."""

from __future__ import annotations

from pathlib import Path

from tests.benchmarks.evaluate_corpus import evaluate_corpus

REPO_ROOT = Path(__file__).resolve().parents[2]
SPIKE_CORPUS = REPO_ROOT / "fixtures" / "synthetic" / "spike_100"


def test_spike_100_digital_tier0_accuracy_and_fpr() -> None:
    """Verify >=98% Tier-0 recall, >=95% F1, <3% negative-control FPR, 0 UTR FPs."""
    metrics = evaluate_corpus(SPIKE_CORPUS, with_ocr=False)

    assert metrics.evaluated_docs >= 75
    assert metrics.negative_control_docs >= 20
    assert metrics.tier0_recall >= 0.98, f"Recall too low: {metrics.tier0_recall}"
    assert metrics.span_f1 >= 0.95, f"Span F1 too low: {metrics.span_f1}"
    assert metrics.negative_control_fpr < 0.03, (
        f"Negative-control FPR {metrics.negative_control_fpr:.4f} exceeds 3% threshold"
    )
    assert metrics.utr_lookalike_fp == 0, f"UTR look-alike FPs: {metrics.utr_lookalike_fp}"
    assert metrics.hidden_layer_detection_rate == 1.0
    assert metrics.zero_pii_candidate_leaks == 0
    assert metrics.tier0_p95_ms_per_doc < 10.0

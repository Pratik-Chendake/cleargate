"""Pytest-benchmark harness for Tier-0 (<2ms/page), 300-DPI burn-in compression, and ONNX pool.

SLA targets:
  - Tier-0 deterministic Indian PII scan: < 2.0 ms / page (p95)
  - Born-digital sanitization budget: <= 15s p95 (per-page raster+encode well under budget)
  - Scanned/OCR sanitization budget: <= 60s p95
All fixtures use 100% synthetic non-real identifiers.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from pathlib import Path
from typing import Any

from app.perf.runtime_config import (
    OnnxModelSpec,
    OnnxSessionPool,
    classify_pil_image,
    compute_300dpi_dimensions,
    encode_300dpi_image,
    select_300dpi_compression,
)
from PIL import Image, ImageDraw

# Clean-room Tier-0 Indian PII patterns & Verhoeff D5 table for standalone latency benchmarking
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _verhoeff_check_digit(payload11: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(payload11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def _verhoeff_valid(digits12: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits12)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


_SYNTH_AADHAAR = "99999999001" + _verhoeff_check_digit("99999999001")

_TIER0_REGEX = re.compile(
    r"(?P<AADHAAR>\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b)"
    r"|(?P<GSTIN>\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b)"
    r"|(?P<PAN>\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b)"
    r"|(?P<IFSC>\b[A-Z]{4}0[A-Z0-9]{6}\b)"
    r"|(?P<MOBILE>\b(?:\+91[\s-]?)?[6-9]\d{9}\b)"
    r"|(?P<EMAIL>\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b)"
)


def _tier0_scan_page(page_text: str) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for m in _TIER0_REGEX.finditer(page_text):
        kind = m.lastgroup
        if kind == "AADHAAR":
            digits = re.sub(r"\D", "", m.group())
            if len(digits) == 12 and _verhoeff_valid(digits):
                hits.append(("AADHAAR", m.start(), m.end()))
        elif kind is not None:
            hits.append((kind, m.start(), m.end()))
    return hits


def _build_synthetic_page_text() -> str:
    block = (
        f"Synthetic KYC Invoice Packet #2026-0042. Applicant ID {_SYNTH_AADHAAR} "
        "PAN AAACP1234F GSTIN 27AAACP1234F1Z5 IFSC SBIN0001234 "
        "Contact +91 9800000001 Email synth-billing@example.invalid. "
        "UTR Reference 123456789012 (non-Aadhaar bank ref starting with 1). "
    )
    # ~2,500 chars representing a dense A4 document page
    return (block * 12)[:2500]


def test_benchmark_tier0_scan_under_2ms_per_page(benchmark: Any) -> None:
    page_text = _build_synthetic_page_text()
    hits = benchmark(_tier0_scan_page, page_text)
    assert any(kind == "AADHAAR" for kind, _, _ in hits)
    assert any(kind == "PAN" for kind, _, _ in hits)
    assert any(kind == "GSTIN" for kind, _, _ in hits)

    # Explicit SLA assertion (< 2.0 ms/page p95)
    timings_ms: list[float] = []
    for _ in range(200):
        t0 = time.perf_counter()
        _tier0_scan_page(page_text)
        timings_ms.append((time.perf_counter() - t0) * 1000.0)
    timings_ms.sort()
    p95_ms = timings_ms[math.ceil(0.95 * len(timings_ms)) - 1]
    assert p95_ms < 2.0, f"Tier-0 p95={p95_ms:.3f} ms exceeded 2.0 ms/page SLA"


def test_benchmark_300dpi_burn_in_compression(benchmark: Any) -> None:
    w, h = compute_300dpi_dimensions(595.0, 842.0, dpi=300)
    # Representative A4 300-DPI grayscale scan with blackout redaction rectangle
    img = Image.new("L", (w, h), color=248)
    draw = ImageDraw.Draw(img)
    draw.rectangle([240, 420, 960, 500], fill=0)
    draw.text((260, 445), "XXXX XXXX 0019", fill=255)

    def compress_page() -> bytes:
        profile = classify_pil_image(img, has_redaction_boxes=True)
        decision = select_300dpi_compression(profile)
        return encode_300dpi_image(img, decision)

    encoded = benchmark(compress_page)
    assert len(encoded) > 0

    # Single-page 300-DPI classify + compress should remain well under 2.5s
    # so a 5-page digital doc meets <= 15s p95 SLA.
    t0 = time.perf_counter()
    compress_page()
    elapsed_s = time.perf_counter() - t0
    assert elapsed_s < 2.5, f"Single 300-DPI page compression took {elapsed_s:.2f}s"


def test_benchmark_onnx_pool_warm_lookup(benchmark: Any, tmp_path: Path) -> None:
    model_bytes = b"synthetic-onnx-bench-weights"
    (tmp_path / "model.onnx").write_bytes(model_bytes)
    spec = OnnxModelSpec(
        model_name="bench_ner",
        relative_path="model.onnx",
        sha256=hashlib.sha256(model_bytes).hexdigest(),
    )
    pool = OnnxSessionPool(model_dir=tmp_path, session_factory=lambda p, opts: {"ok": True})
    pool.warmup([spec])

    session = benchmark(pool.get_session, spec)
    assert session == {"ok": True}
    assert pool.stats().misses == 1

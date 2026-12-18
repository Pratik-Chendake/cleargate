"""Unit tests for services/worker/app/perf/runtime_config.py."""

from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

import pytest
from app.perf.runtime_config import (
    CompressionFormat,
    MemoryBudgetConfig,
    MemoryBudgetExceededError,
    MemoryBudgetGuard,
    ModelIntegrityError,
    OnnxModelSpec,
    OnnxSessionPool,
    PageImageProfile,
    UnsafeModelFormatError,
    apply_cpu_thread_pinning,
    classify_pil_image,
    compute_300dpi_dimensions,
    compute_cpu_thread_config,
    encode_300dpi_image,
    estimate_raster_bytes,
    get_onnx_session_pool,
    select_300dpi_compression,
)
from PIL import Image, ImageDraw


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_cpu_thread_pinning_caps_and_applies_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "WORKER_ORT_INTRA_THREADS",
        "WORKER_ORT_INTER_THREADS",
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = compute_cpu_thread_config(available_cpus=16.0, max_intra_threads=4, max_inter_threads=1)
    assert cfg.intra_op_num_threads == 4
    assert cfg.inter_op_num_threads == 1
    assert cfg.omp_num_threads == 4

    applied = apply_cpu_thread_pinning(cfg, overwrite_env=True)
    assert os.environ["OMP_NUM_THREADS"] == "4"
    assert os.environ["OPENBLAS_NUM_THREADS"] == "1"
    assert os.environ["MKL_NUM_THREADS"] == "1"
    assert applied == cfg


def test_onnx_pool_rejects_pickle_pt_and_remote_uris(tmp_path: Path) -> None:
    pool = OnnxSessionPool(model_dir=tmp_path, session_factory=lambda p, opts: {"path": p})

    for bad_rel in ("weights.pkl", "detector.pt", "model.pth", "https://example.com/m.onnx"):
        spec = OnnxModelSpec(
            model_name="bad",
            relative_path=bad_rel,
            sha256="a" * 64,
        )
        with pytest.raises(UnsafeModelFormatError):
            pool.get_session(spec)

    traversal = OnnxModelSpec(
        model_name="escape",
        relative_path="../escape.onnx",
        sha256="a" * 64,
    )
    with pytest.raises(UnsafeModelFormatError):
        pool.get_session(traversal)


def test_onnx_pool_verifies_sha256_and_caches_warm_singleton(tmp_path: Path) -> None:
    model_bytes = b"synthetic-onnx-graph-bytes-v1"
    model_file = tmp_path / "pii_ner_int8.onnx"
    model_file.write_bytes(model_bytes)
    good_sha = _sha256_bytes(model_bytes)

    load_calls = 0

    def fake_factory(path: Path, opts: dict[str, object]) -> dict[str, object]:
        nonlocal load_calls
        load_calls += 1
        return {"path": str(path), "opts": opts}

    pool = get_onnx_session_pool(model_dir=tmp_path, reset=True, session_factory=fake_factory)
    bad_spec = OnnxModelSpec(
        model_name="pii_ner",
        relative_path="pii_ner_int8.onnx",
        sha256="0" * 64,
    )
    with pytest.raises(ModelIntegrityError):
        pool.get_session(bad_spec)

    good_spec = OnnxModelSpec(
        model_name="pii_ner",
        relative_path="pii_ner_int8.onnx",
        sha256=good_sha,
    )
    timings = pool.warmup([good_spec])
    assert "pii_ner" in timings

    # Concurrent reads must all hit the single warm session
    results: list[object] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(pool.get_session(good_spec))
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert len(results) == 12
    assert load_calls == 1
    assert all(r is results[0] for r in results)

    stats = pool.stats()
    assert stats.misses == 1
    assert stats.hits == 12
    assert stats.warmups == 1
    assert stats.active_sessions == 1


def test_300dpi_compression_selector_matrix() -> None:
    bilevel = select_300dpi_compression(
        PageImageProfile(width_px=2479, height_px=3508, mode="1", is_bilevel=True)
    )
    assert bilevel.format is CompressionFormat.CCITT_G4
    assert bilevel.pdf_filter == "CCITTFaxDecode"

    gray_text = select_300dpi_compression(
        PageImageProfile(width_px=2479, height_px=3508, mode="L", has_photographs=False)
    )
    assert gray_text.format is CompressionFormat.FLATE_GRAY
    assert gray_text.pdf_filter == "FlateDecode"

    photo_redacted = select_300dpi_compression(
        PageImageProfile(
            width_px=2479,
            height_px=3508,
            mode="RGB",
            has_photographs=True,
            has_redaction_boxes=True,
        )
    )
    assert photo_redacted.format is CompressionFormat.JPEG_DCT
    assert photo_redacted.pdf_filter == "DCTDecode"
    assert photo_redacted.jpeg_quality == 85
    assert photo_redacted.jpeg_subsampling == "4:4:4"

    archival_lossless = select_300dpi_compression(
        PageImageProfile(
            width_px=2479,
            height_px=3508,
            mode="RGB",
            has_photographs=True,
            prefer_lossless=True,
        )
    )
    assert archival_lossless.format is CompressionFormat.PNG_FLATE
    assert archival_lossless.pdf_filter == "FlateDecode"

    assert estimate_raster_bytes(2479, 3508, bilevel) < estimate_raster_bytes(2479, 3508, photo_redacted)


def test_classify_and_encode_300dpi_pillow_images() -> None:
    # A4 300 DPI dimensions
    w, h = compute_300dpi_dimensions(595.0, 842.0, dpi=300)
    assert (w, h) == (2479, 3508)

    # Bi-level synthetic scan
    bw_img = Image.new("1", (600, 800), color=1)
    draw = ImageDraw.Draw(bw_img)
    draw.rectangle([50, 50, 250, 110], fill=0)
    bw_profile = classify_pil_image(bw_img)
    bw_decision = select_300dpi_compression(bw_profile)
    assert bw_decision.format is CompressionFormat.CCITT_G4
    encoded_bw = encode_300dpi_image(bw_img, bw_decision)
    assert len(encoded_bw) > 0

    # Color photographic gradient + redaction blackout box
    rgb_img = Image.new("RGB", (600, 800))
    px = rgb_img.load()
    assert px is not None
    for y in range(800):
        for x in range(600):
            px[x, y] = ((x * 255) // 600, (y * 255) // 800, ((x + y) * 127) // 1400)
    ImageDraw.Draw(rgb_img).rectangle([80, 120, 320, 180], fill=(0, 0, 0))
    rgb_profile = classify_pil_image(rgb_img, has_redaction_boxes=True)
    rgb_decision = select_300dpi_compression(rgb_profile)
    assert rgb_decision.format is CompressionFormat.JPEG_DCT
    encoded_rgb = encode_300dpi_image(rgb_img, rgb_decision)
    assert encoded_rgb[:2] == b"\xff\xd8"  # Valid JPEG SOI marker


def test_memory_budget_guard_soft_gc_and_fail_closed() -> None:
    # Under soft limit
    guard_ok = MemoryBudgetGuard(
        MemoryBudgetConfig(max_rss_mb=1536, soft_rss_ratio=0.75),
        rss_reader=lambda: 512 * 1024 * 1024,
        cgroup_limit_reader=lambda: None,
    )
    snap = guard_ok.check_rss("unit_ok")
    assert snap.rss_mb == 512.0
    assert not snap.soft_limit_triggered

    # Cgroup limit tighter than config max_rss_mb (1024 MB * 0.90 = 921.6 MB)
    guard_over = MemoryBudgetGuard(
        MemoryBudgetConfig(max_rss_mb=1536, soft_rss_ratio=0.75),
        rss_reader=lambda: 980 * 1024 * 1024,
        cgroup_limit_reader=lambda: 1024 * 1024 * 1024,
    )
    with pytest.raises(MemoryBudgetExceededError):
        guard_over.check_rss("raster_burn_in")

    # Pixel allocation ceiling guard
    total_px = guard_ok.check_raster_allocation(2479, 3508, cumulative_pixels=0)
    assert total_px == 2479 * 3508
    with pytest.raises(MemoryBudgetExceededError):
        guard_ok.check_raster_allocation(10000, 10000)

    with guard_ok.track_stage("noop") as telemetry:
        _ = sum(range(1000))
    assert len(telemetry) == 1
    assert telemetry[0].stage_name == "noop"

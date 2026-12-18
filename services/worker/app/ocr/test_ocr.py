"""Unit and invariant tests for services/worker/app/ocr."""

from __future__ import annotations

import ast
import io
import json
import logging
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest
from PIL import Image, ImageDraw

from app.ocr import (
    LOW_CONFIDENCE_THRESHOLD,
    ImageSafetyConfig,
    ImageSafetyError,
    OCRDetection,
    OCREngine,
    OCRPipeline,
    PageTriageDecision,
    PageTriageMetrics,
    PreprocessConfig,
    RapidOCRConfig,
    RapidOCREngine,
    TesseractConfig,
    TesseractSubprocessEngine,
    compute_image_area_ratio,
    compute_text_quality_metrics,
    estimate_deskew_angle_deg,
    map_rect_to_normalized_bbox,
    parse_tesseract_tsv,
    parse_tesseract_version,
    preprocess_page_image,
    triage_page_metrics,
    triage_pdf_page_from_pdfplumber,
)

OCR_DIR = Path(__file__).resolve().parent
CONTRACTS_PATH = OCR_DIR.parents[3] / "contracts" / "worker_schemas.json"


def _make_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_forbidden_imports_and_shell_usage() -> None:
    """Ensure zero PyMuPDF/fitz, LiteLLM, llm-guard, pickle, or shell=True in app/ocr."""
    forbidden_modules = {"fitz", "pymupdf", "litellm", "llm_guard", "pickle"}
    for py_file in OCR_DIR.glob("*.py"):
        if py_file.name.startswith("test_"):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0].lower()
                    assert top not in forbidden_modules, f"Forbidden import {top} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0].lower()
                assert top not in forbidden_modules, f"Forbidden import {top} in {py_file.name}"
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                        assert kw.value.value is False, f"shell=True forbidden in {py_file.name}"


def test_triage_decisions_native_scanned_garbled_hybrid() -> None:
    """Verify page-level triage routes native, scanned, garbled, and hybrid pages."""
    native = triage_page_metrics(
        PageTriageMetrics(
            page_number=1,
            page_width_pts=595.0,
            page_height_pts=842.0,
            native_char_count=650,
            alnum_char_count=510,
            garbled_char_ratio=0.0,
            image_count=1,
            image_area_ratio=0.05,
            has_embedded_fonts=True,
        )
    )
    assert native.decision == PageTriageDecision.NATIVE_TEXT
    assert native.needs_ocr is False

    scanned = triage_page_metrics(
        PageTriageMetrics(
            page_number=2,
            page_width_pts=595.0,
            page_height_pts=842.0,
            native_char_count=0,
            alnum_char_count=0,
            garbled_char_ratio=0.0,
            image_count=1,
            image_area_ratio=0.98,
            has_embedded_fonts=False,
        )
    )
    assert scanned.decision == PageTriageDecision.OCR_REQUIRED
    assert scanned.needs_ocr is True

    watermark_scan = triage_page_metrics(
        PageTriageMetrics(
            page_number=3,
            page_width_pts=595.0,
            page_height_pts=842.0,
            native_char_count=45,
            alnum_char_count=35,
            garbled_char_ratio=0.0,
            image_count=1,
            image_area_ratio=0.88,
            has_embedded_fonts=True,
        )
    )
    assert watermark_scan.decision == PageTriageDecision.OCR_REQUIRED
    assert watermark_scan.needs_ocr is True

    hybrid = triage_page_metrics(
        PageTriageMetrics(
            page_number=4,
            page_width_pts=595.0,
            page_height_pts=842.0,
            native_char_count=400,
            alnum_char_count=310,
            garbled_char_ratio=0.0,
            image_count=1,
            image_area_ratio=0.42,
            has_embedded_fonts=True,
        )
    )
    assert hybrid.decision == PageTriageDecision.HYBRID_OCR
    assert hybrid.needs_ocr is True

    garbled_text = "Header " + ("\ufffd" * 30) + "(cid:12)(cid:13)"
    total, alnum, garbled_ratio = compute_text_quality_metrics(garbled_text)
    assert total > 30
    assert garbled_ratio > 0.5
    garbled = triage_page_metrics(
        PageTriageMetrics(
            page_number=5,
            page_width_pts=595.0,
            page_height_pts=842.0,
            native_char_count=total,
            alnum_char_count=alnum,
            garbled_char_ratio=garbled_ratio,
            image_count=0,
            image_area_ratio=0.0,
            has_embedded_fonts=True,
        )
    )
    assert garbled.decision == PageTriageDecision.OCR_REQUIRED


def test_triage_overlapping_images_and_pdfplumber_adapter() -> None:
    """Overlapping image ratios clamp <= 1.0 and pdfplumber page adapter works cleanly."""
    ratio = compute_image_area_ratio(
        100.0,
        100.0,
        [(0.0, 0.0, 80.0, 80.0), (20.0, 20.0, 100.0, 100.0)],
    )
    assert 0.85 <= ratio <= 1.0

    fake_page = SimpleNamespace(
        page_number=2,
        width=600.0,
        height=800.0,
        images=[{"x0": 0.0, "top": 0.0, "x1": 600.0, "bottom": 800.0}],
        chars=[],
        extract_text=lambda: "Page 2",
    )
    res = triage_pdf_page_from_pdfplumber(fake_page)
    assert res.page_number == 2
    assert res.decision == PageTriageDecision.OCR_REQUIRED


def test_image_safety_guard_rejects_decompression_bomb_and_oversized_bytes() -> None:
    """Image safety guard rejects images exceeding MAX_IMAGE_PIXELS or byte limits."""
    img = Image.new("RGB", (1500, 1500), color=(255, 255, 255))
    png_bytes = _make_png_bytes(img)

    # 1500 * 1500 = 2,250,000 > 1,000,000 cap
    strict_safety = ImageSafetyConfig(max_image_pixels=1_000_000)
    with pytest.raises(ImageSafetyError):
        preprocess_page_image(png_bytes, safety=strict_safety)

    tiny_byte_safety = ImageSafetyConfig(max_file_bytes=1024)
    with pytest.raises(ImageSafetyError):
        preprocess_page_image(png_bytes, safety=tiny_byte_safety)


def test_downscale_over_2k_to_1080p_2k_and_rgba_normalization() -> None:
    """Images > 2048px are downscaled into 1080p-2K and RGBA is composited on white."""
    rgba = Image.new("RGBA", (3200, 2400), color=(0, 0, 0, 0))
    draw = ImageDraw.Draw(rgba)
    draw.rectangle((400, 400, 1200, 800), fill=(20, 20, 20, 255))

    pre = preprocess_page_image(
        rgba,
        config=PreprocessConfig(
            max_dimension=2048,
            downscale_target_dim=1920,
            enable_deskew=False,
        ),
    )
    assert pre.image.mode == "RGB"
    assert pre.image.size == (1920, 1440)
    assert pre.transform.original_width == 3200
    assert pre.transform.original_height == 2400
    assert pre.transform.processed_width == 1920
    assert pre.transform.processed_height == 1440
    # Transparent background should be composited onto white (255, 255, 255)
    px = pre.image.getpixel((10, 10))
    assert isinstance(px, tuple) and px[0] >= 250


def test_deskew_estimation_and_inverse_affine_bbox_roundtrip() -> None:
    """Deskew recovers synthetic tilt and inverse affine maps boxes accurately back to [0,1]."""
    # Create a clean 3000x2000 document image with horizontal text-like bars + a target marker box
    w, h = 3000, 2000
    base = Image.new("RGB", (w, h), color=(255, 255, 255))
    draw = ImageDraw.Draw(base)
    for y in range(250, 1750, 120):
        draw.rectangle((300, y, 2600, y + 26), fill=(20, 20, 20))

    # Paint a horizontal text-box target BEFORE tilting (simulating a real scanned text line)
    draw.rectangle((600, 500, 1200, 560), fill=(255, 0, 0))

    # Tilt the image clockwise by 5.0 degrees (PIL rotate(-5.0) tilts clockwise)
    tilted = base.rotate(-5.0, resample=Image.Resampling.BICUBIC, fillcolor=(255, 255, 255))

    # Measure ground-truth normalized bbox of the red box in the tilted input page
    tilted_arr = np.asarray(tilted)
    t_red = (tilted_arr[:, :, 0] > 180) & (tilted_arr[:, :, 1] < 80) & (tilted_arr[:, :, 2] < 80)
    t_ys, t_xs = np.where(t_red)
    assert len(t_xs) > 100
    expected_x0 = float(t_xs.min()) / w
    expected_y0 = float(t_ys.min()) / h
    expected_x1 = float(t_xs.max()) / w
    expected_y1 = float(t_ys.max()) / h

    estimated = estimate_deskew_angle_deg(tilted)
    assert abs(estimated - 5.0) <= 0.8

    pre = preprocess_page_image(
        tilted,
        config=PreprocessConfig(
            max_dimension=2048,
            downscale_target_dim=2048,
            enable_contrast_normalization=False,
            enable_sharpen=False,
            enable_deskew=True,
        ),
    )
    assert max(pre.image.size) <= 2300  # expanded slightly from 2048 due to rotation

    # Find the deskewed red target box in the preprocessed image
    arr = np.asarray(pre.image)
    red_mask = (arr[:, :, 0] > 180) & (arr[:, :, 1] < 80) & (arr[:, :, 2] < 80)
    ys, xs = np.where(red_mask)
    assert len(xs) > 100

    proc_x0, proc_y0, proc_x1, proc_y1 = float(xs.min()), float(ys.min()), float(xs.max()), float(ys.max())
    mapped = map_rect_to_normalized_bbox(proc_x0, proc_y0, proc_x1, proc_y1, pre.transform)

    # Exact forward/inverse matrix round-trip check
    fwd = np.asarray(pre.transform.forward_matrix)
    inv = np.asarray(pre.transform.inverse_matrix)
    assert np.allclose(fwd @ inv, np.eye(3), atol=1e-9)

    assert abs(mapped.x0 - expected_x0) < 0.005
    assert abs(mapped.y0 - expected_y0) < 0.005
    assert abs(mapped.x1 - expected_x1) < 0.005
    assert abs(mapped.y1 - expected_y1) < 0.005


def test_rapidocr_adapter_protocol_and_offline_config(tmp_path: Path) -> None:
    """RapidOCREngine satisfies OCREngine protocol and parses RapidOCR quad outputs."""
    (tmp_path / "ch_PP-OCRv4_det_infer.onnx").write_bytes(b"det")
    (tmp_path / "ch_PP-OCRv4_rec_infer.onnx").write_bytes(b"rec")

    def fake_runner(bgr_img: np.ndarray) -> tuple[list[Any], list[float]]:
        assert bgr_img.ndim == 3 and bgr_img.shape[2] == 3
        return (
            [
                [[[10, 20], [110, 20], [110, 45], [10, 45]], "PAN: ABCDE1234F", 0.96],
                [[[10, 60], [150, 60], [150, 85], [10, 85]], "   ", 0.99],
                [[10, 100, 200, 130], "BlurryText", "0.72"],
            ],
            [0.01, 0.01, 0.02],
        )

    engine = RapidOCREngine(
        config=RapidOCRConfig(model_dir=str(tmp_path)),
        runner=fake_runner,
    )
    assert isinstance(engine, OCREngine)
    assert engine.is_available() is True
    kwargs = engine._build_kwargs()
    assert kwargs["det_model_path"].endswith("ch_PP-OCRv4_det_infer.onnx")
    assert kwargs["rec_model_path"].endswith("ch_PP-OCRv4_rec_infer.onnx")

    detections = engine.recognize(Image.new("RGB", (300, 200), (255, 255, 255)))
    assert len(detections) == 2
    assert detections[0].text == "PAN: ABCDE1234F"
    assert detections[0].confidence == pytest.approx(0.96)
    assert detections[1].confidence == pytest.approx(0.72)


def test_tesseract_tsv_parser_and_subprocess_adapter() -> None:
    """Tesseract adapter verifies v5+, rejects lang injection, and parses TSV quotes cleanly."""
    assert parse_tesseract_version("tesseract 5.3.4\n leptonica-1.82.0") == (5, 3, 4)
    assert parse_tesseract_version("tesseract v5.4.0.20240606") == (5, 4, 0)

    sample_tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n"
        "4\t1\t1\t1\t1\t0\t10\t10\t300\t30\t-1\t\n"
        '5\t1\t1\t1\t1\t1\t10\t10\t80\t30\t95.0\t"Invoice"\n'
        "5\t1\t1\t1\t1\t2\t100\t10\t120\t30\t64.0\t999988887777\n"
        "5\t1\t1\t1\t2\t1\t10\t60\t140\t28\t91.0\tVerified"
    )

    line_dets = parse_tesseract_tsv(sample_tsv, granularity="line", line_confidence_agg="min")
    assert len(line_dets) == 2
    assert line_dets[0].text == '"Invoice" 999988887777'
    assert line_dets[0].confidence == pytest.approx(0.64)
    assert line_dets[1].confidence == pytest.approx(0.91)

    word_dets = parse_tesseract_tsv(sample_tsv, granularity="word")
    assert len(word_dets) == 3

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert kwargs.get("shell") is False
        calls.append(cmd)
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=b"tesseract 5.3.4\n", stderr=b"")
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=sample_tsv.encode("utf-8"),
            stderr=b"",
        )

    tess = TesseractSubprocessEngine(
        config=TesseractConfig(tesseract_cmd="tesseract"),
        subprocess_runner=fake_run,
    )
    assert isinstance(tess, OCREngine)
    assert tess.is_available() is True

    with pytest.raises(ValueError):
        tess.recognize(Image.new("RGB", (100, 100)), lang="eng;whoami")

    dets = tess.recognize(Image.new("RGB", (400, 200), (255, 255, 255)), lang="eng")
    assert len(dets) == 2
    assert any("--psm" in c for c in calls)


def test_pipeline_amber_review_flagging_contract_and_zero_pii_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Pipeline flags <0.80 spans for amber human review, matches schema, and logs zero PII."""
    secret_pan = "SYNTH9999Z"
    secret_aadhaar = "2345 6789 0123"

    def fake_rapidocr(_: np.ndarray) -> tuple[list[Any], list[float]]:
        return (
            [
                [[[10, 50], [190, 50], [190, 80], [10, 80]], secret_pan, 0.94],
                [[[10, 120], [240, 120], [240, 150], [10, 150]], secret_aadhaar, 0.71],
            ],
            [0.01],
        )

    pipeline = OCRPipeline(
        primary_engine=RapidOCREngine(runner=fake_rapidocr),
        fallback_engine=TesseractSubprocessEngine(
            config=TesseractConfig(tesseract_cmd="__nonexistent_tess__")
        ),
        preprocess_config=PreprocessConfig(enable_deskew=False),
    )

    img = Image.new("RGB", (800, 600), (255, 255, 255))
    with caplog.at_level(logging.INFO):
        res = pipeline.process_image(img, page_number=1)

    assert res.requires_human_attention is True
    assert res.review_status == "amber_review"
    assert len(res.low_confidence_flags) == 1
    flag = res.low_confidence_flags[0]
    assert flag.severity == "amber"
    assert flag.threshold == LOW_CONFIDENCE_THRESHOLD
    assert flag.confidence == pytest.approx(0.71)
    assert flag.span_index == 1

    # Verify reading-order char offsets match page_text slice exactly
    for span in res.spans:
        assert res.page_text[span.char_start:span.char_end] == span.text

    # Verify TextSpan serialization satisfies contracts/worker_schemas.json keys exactly
    schema = json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))
    expected_span_keys = set(schema["$defs"]["TextSpan"]["properties"].keys())
    expected_bbox_keys = set(schema["$defs"]["BBoxNormalized"]["properties"].keys())
    for span in res.spans:
        dumped = span.model_dump()
        assert set(dumped.keys()) == expected_span_keys
        assert set(dumped["bbox"].keys()) == expected_bbox_keys

    # Zero raw PII in logs
    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_pan not in all_logs
    assert secret_aadhaar not in all_logs


def test_pipeline_fallback_on_low_confidence() -> None:
    """Pipeline falls back to secondary engine when primary mean confidence < 0.80."""

    def weak_primary(_: np.ndarray) -> tuple[list[Any], list[float]]:
        return ([[[[10, 10], [100, 10], [100, 30], [10, 30]], "Blurry", 0.55]], [0.01])

    class StrongFallback:
        name = "tesseract"
        source_tag = "ocr_tesseract"

        def is_available(self) -> bool:
            return True

        def recognize(self, image: Image.Image, *, lang: str = "eng") -> list[OCRDetection]:
            _ = (image, lang)
            return [
                OCRDetection(
                    text="ClearText",
                    confidence=0.92,
                    quad=((10.0, 10.0), (120.0, 10.0), (120.0, 30.0), (10.0, 30.0)),
                    source="ocr_tesseract",
                )
            ]

    pipeline = OCRPipeline(
        primary_engine=RapidOCREngine(runner=weak_primary),
        fallback_engine=StrongFallback(),  # type: ignore[arg-type]
        preprocess_config=PreprocessConfig(enable_deskew=False),
    )
    res = pipeline.process_image(Image.new("RGB", (400, 300), (255, 255, 255)))
    assert res.engine_used == "ocr_tesseract"
    assert res.review_status == "ok"
    assert res.requires_human_attention is False
    assert res.page_text == "ClearText"


def test_live_pypdfium2_pdfplumber_and_rapidocr() -> None:
    """Exercise real pypdfium2, pdfplumber, and rapidocr-onnxruntime when installed."""
    pdfplumber = pytest.importorskip("pdfplumber")
    pytest.importorskip("pypdfium2")
    pytest.importorskip("rapidocr_onnxruntime")
    reportlab_canvas = pytest.importorskip("reportlab.pdfgen.canvas")
    reportlab_utils = pytest.importorskip("reportlab.lib.utils")

    from PIL import ImageFont

    from app.ocr import render_pdf_page_to_pil, triage_pdf_document

    # Build a synthetic scanned-text image for page 2
    scan_img = Image.new("RGB", (1000, 400), (255, 255, 255))
    draw = ImageDraw.Draw(scan_img)
    draw.text((60, 150), "SYNTHETIC INVOICE NO 884422", fill=(0, 0, 0), font=ImageFont.load_default(size=42))
    scan_buf = io.BytesIO()
    scan_img.save(scan_buf, format="PNG")
    scan_buf.seek(0)

    # Create a 2-page PDF: page 1 born-digital text, page 2 full-page scanned image
    pdf_buf = io.BytesIO()
    c = reportlab_canvas.Canvas(pdf_buf, pagesize=(595, 842))
    c.drawString(72, 750, "Synthetic Born-Digital Invoice Header for Triage Verification")
    c.drawString(72, 720, "Line 2: Pure vector PDF text layer with zero full-page raster image.")
    c.showPage()
    c.drawImage(reportlab_utils.ImageReader(scan_buf), 20, 100, width=555, height=640)
    c.showPage()
    c.save()
    pdf_bytes = pdf_buf.getvalue()

    triage_results = triage_pdf_document(pdf_bytes)
    assert len(triage_results) == 2
    assert triage_results[0].decision == PageTriageDecision.NATIVE_TEXT
    assert triage_results[0].needs_ocr is False
    assert triage_results[1].decision == PageTriageDecision.OCR_REQUIRED
    assert triage_results[1].needs_ocr is True

    with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
        p1 = triage_pdf_page_from_pdfplumber(pdf.pages[0], page_number=1)
        p2 = triage_pdf_page_from_pdfplumber(pdf.pages[1], page_number=2)
        assert p1.decision == PageTriageDecision.NATIVE_TEXT
        assert p2.decision == PageTriageDecision.OCR_REQUIRED

    rendered_p2 = render_pdf_page_to_pil(pdf_bytes, page_number=2, dpi=150)
    assert rendered_p2.mode == "RGB"
    assert rendered_p2.width > 500

    live_pipeline = OCRPipeline(
        primary_engine=RapidOCREngine(),
        fallback_engine=TesseractSubprocessEngine(
            config=TesseractConfig(tesseract_cmd="__nonexistent_tess__")
        ),
        preprocess_config=PreprocessConfig(enable_deskew=False),
    )
    ocr_res = live_pipeline.process_image(rendered_p2, page_number=2, preferred_engine="rapidocr")
    assert ocr_res.engine_used == "ocr_rapidocr"
    assert "884422" in ocr_res.page_text or "INVOICE" in ocr_res.page_text.upper()

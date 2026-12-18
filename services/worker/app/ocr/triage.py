"""Page-level triage deciding native text extraction vs scanned/hybrid OCR.

Uses pypdfium2 (Apache-2.0/BSD) or pdfplumber (MIT) metrics.
NEVER imports PyMuPDF (fitz). Never logs extracted text (zero raw PII).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.ocr.models import PageTriageDecision, PageTriageMetrics, PageTriageResult

logger = logging.getLogger(__name__)

_CID_PATTERN = re.compile(r"\(cid:\d+\)")


class TriageThresholds(BaseModel):
    """Configurable thresholds for page-level native vs OCR classification."""

    model_config = ConfigDict(extra="forbid")

    min_native_chars: int = Field(default=30, ge=0)
    min_alnum_chars: int = Field(default=20, ge=0)
    rich_native_alnum_chars: int = Field(default=120, ge=1)
    max_garbled_ratio: float = Field(default=0.15, ge=0.0, le=1.0)
    dominant_image_area_ratio: float = Field(default=0.70, ge=0.0, le=1.0)
    hybrid_image_area_ratio: float = Field(default=0.35, ge=0.0, le=1.0)


def compute_text_quality_metrics(text: str) -> tuple[int, int, float]:
    """Compute (native_char_count, alnum_char_count, garbled_char_ratio) without storing PII."""
    if not text:
        return 0, 0, 0.0

    stripped = text.strip()
    if not stripped:
        return 0, 0, 0.0

    total_chars = len(stripped)
    alnum_chars = sum(1 for ch in stripped if ch.isalnum())

    cid_matches = sum(len(m.group(0)) for m in _CID_PATTERN.finditer(stripped))
    bad_chars = 0
    for ch in stripped:
        code = ord(ch)
        is_pua = 0xE000 <= code <= 0xF8FF  # Private Use Area (broken glyph mapping)
        is_ctrl = code < 32 and ch not in ("\n", "\r", "\t")
        if ch == "\ufffd" or is_pua or is_ctrl:
            bad_chars += 1

    garbled_ratio = min(1.0, (bad_chars + cid_matches) / max(1, total_chars))
    return total_chars, alnum_chars, round(garbled_ratio, 6)


def compute_image_area_ratio(
    page_width: float,
    page_height: float,
    image_boxes: list[tuple[float, float, float, float]],
) -> float:
    """Estimate fraction of page area covered by raster images (clamped to [0.0, 1.0]).

    Uses a lightweight 100x100 occupancy grid when multiple images exist so overlapping
    images are not double-counted above 1.0.
    """
    if page_width <= 0.0 or page_height <= 0.0 or not image_boxes:
        return 0.0

    if len(image_boxes) == 1:
        x0, y0, x1, y1 = image_boxes[0]
        cx0 = max(0.0, min(page_width, min(x0, x1)))
        cx1 = max(0.0, min(page_width, max(x0, x1)))
        cy0 = max(0.0, min(page_height, min(y0, y1)))
        cy1 = max(0.0, min(page_height, max(y0, y1)))
        area = max(0.0, cx1 - cx0) * max(0.0, cy1 - cy0)
        return min(1.0, round(area / (page_width * page_height), 6))

    grid_n = 100
    covered = bytearray(grid_n * grid_n)
    for x0, y0, x1, y1 in image_boxes:
        nx0 = max(0, min(grid_n, int((min(x0, x1) / page_width) * grid_n)))
        nx1 = max(0, min(grid_n, int(((max(x0, x1) / page_width) * grid_n) + 0.9999)))
        ny0 = max(0, min(grid_n, int((min(y0, y1) / page_height) * grid_n)))
        ny1 = max(0, min(grid_n, int(((max(y0, y1) / page_height) * grid_n) + 0.9999)))
        for gy in range(ny0, ny1):
            row_offset = gy * grid_n
            for gx in range(nx0, nx1):
                covered[row_offset + gx] = 1

    return min(1.0, round(sum(covered) / (grid_n * grid_n), 6))


def triage_page_metrics(
    metrics: PageTriageMetrics,
    thresholds: TriageThresholds | None = None,
) -> PageTriageResult:
    """Classify a single page as NATIVE_TEXT, OCR_REQUIRED, or HYBRID_OCR."""
    cfg = thresholds or TriageThresholds()
    reasons: list[str] = []

    if metrics.garbled_char_ratio >= cfg.max_garbled_ratio and metrics.native_char_count > 0:
        reasons.append("garbled_text_encoding")
        decision = PageTriageDecision.OCR_REQUIRED
    elif (
        metrics.native_char_count < cfg.min_native_chars
        or metrics.alnum_char_count < cfg.min_alnum_chars
    ):
        reasons.append("sparse_or_empty_native_text")
        if metrics.image_count > 0:
            reasons.append("raster_images_present")
        decision = PageTriageDecision.OCR_REQUIRED
    elif (
        metrics.image_area_ratio >= cfg.dominant_image_area_ratio
        and metrics.alnum_char_count < cfg.rich_native_alnum_chars
    ):
        reasons.append("dominant_raster_image_coverage")
        decision = PageTriageDecision.OCR_REQUIRED
    elif metrics.image_area_ratio >= cfg.hybrid_image_area_ratio:
        reasons.append("significant_embedded_raster_image")
        decision = PageTriageDecision.HYBRID_OCR
    elif not metrics.has_embedded_fonts and metrics.image_count > 0:
        reasons.append("missing_fonts_with_images")
        decision = PageTriageDecision.OCR_REQUIRED
    else:
        reasons.append("sufficient_native_text")
        decision = PageTriageDecision.NATIVE_TEXT

    logger.info(
        "ocr.triage page=%d decision=%s native_chars=%d alnum=%d garbled=%.3f images=%d img_ratio=%.3f",
        metrics.page_number,
        decision.value,
        metrics.native_char_count,
        metrics.alnum_char_count,
        metrics.garbled_char_ratio,
        metrics.image_count,
        metrics.image_area_ratio,
    )
    return PageTriageResult(
        page_number=metrics.page_number,
        decision=decision,
        reasons=reasons,
        metrics=metrics,
    )


def triage_pdf_page_from_pdfplumber(
    page: Any,
    page_number: int | None = None,
    thresholds: TriageThresholds | None = None,
) -> PageTriageResult:
    """Run triage on an open pdfplumber Page object without touching PyMuPDF."""
    pno = page_number if page_number is not None else int(getattr(page, "page_number", 1))
    width = float(getattr(page, "width", 612.0) or 612.0)
    height = float(getattr(page, "height", 792.0) or 792.0)
    raw_text = page.extract_text() or ""
    char_count, alnum_count, garbled_ratio = compute_text_quality_metrics(raw_text)

    images = getattr(page, "images", None) or []
    boxes: list[tuple[float, float, float, float]] = []
    for img in images:
        x0 = float(img.get("x0", 0.0))
        top = float(img.get("top", 0.0))
        x1 = float(img.get("x1", 0.0))
        bottom = float(img.get("bottom", 0.0))
        boxes.append((x0, top, x1, bottom))

    image_ratio = compute_image_area_ratio(width, height, boxes)
    chars_list = getattr(page, "chars", None)
    has_fonts = bool(chars_list) if chars_list is not None else (char_count > 0)

    metrics = PageTriageMetrics(
        page_number=pno,
        page_width_pts=width,
        page_height_pts=height,
        native_char_count=char_count,
        alnum_char_count=alnum_count,
        garbled_char_ratio=garbled_ratio,
        image_count=len(boxes),
        image_area_ratio=image_ratio,
        has_embedded_fonts=has_fonts,
    )
    return triage_page_metrics(metrics, thresholds=thresholds)


def triage_pdf_page_from_pypdfium2(
    pdf_page: Any,
    page_number: int,
    thresholds: TriageThresholds | None = None,
) -> PageTriageResult:
    """Run triage on a pypdfium2 PdfPage object without touching PyMuPDF."""
    import pypdfium2.raw as pdfium_c  # type: ignore[import-untyped]

    width, height = pdf_page.get_size()
    width_f = max(1.0, float(width))
    height_f = max(1.0, float(height))

    textpage = pdf_page.get_textpage()
    try:
        raw_text = textpage.get_text_range() or ""
    finally:
        textpage.close()

    char_count, alnum_count, garbled_ratio = compute_text_quality_metrics(raw_text)

    boxes: list[tuple[float, float, float, float]] = []
    for obj in pdf_page.get_objects(filter=[pdfium_c.FPDF_PAGEOBJ_IMAGE]):
        left, bottom, right, top = obj.get_bounds()
        boxes.append((float(left), float(bottom), float(right), float(top)))

    image_ratio = compute_image_area_ratio(width_f, height_f, boxes)
    metrics = PageTriageMetrics(
        page_number=page_number,
        page_width_pts=width_f,
        page_height_pts=height_f,
        native_char_count=char_count,
        alnum_char_count=alnum_count,
        garbled_char_ratio=garbled_ratio,
        image_count=len(boxes),
        image_area_ratio=image_ratio,
        has_embedded_fonts=char_count > 0,
    )
    return triage_page_metrics(metrics, thresholds=thresholds)


def triage_pdf_document(
    pdf_source: str | Path | bytes,
    thresholds: TriageThresholds | None = None,
) -> list[PageTriageResult]:
    """Triage all pages of a PDF using pypdfium2 (zero PyMuPDF/fitz)."""
    import pypdfium2 as pdfium  # type: ignore[import-untyped]

    doc = pdfium.PdfDocument(pdf_source)
    results: list[PageTriageResult] = []
    try:
        for idx in range(len(doc)):
            page = doc[idx]
            try:
                results.append(
                    triage_pdf_page_from_pypdfium2(
                        page,
                        page_number=idx + 1,
                        thresholds=thresholds,
                    )
                )
            finally:
                page.close()
    finally:
        doc.close()
    return results


def render_pdf_page_to_pil(
    pdf_source: str | Path | bytes,
    page_number: int,
    dpi: int = 200,
) -> Any:
    """Render a 1-indexed PDF page to an RGB PIL.Image via pypdfium2."""
    import pypdfium2 as pdfium  # type: ignore[import-untyped]

    if page_number < 1:
        raise ValueError(f"page_number must be >= 1, got {page_number}")
    if dpi < 72 or dpi > 600:
        raise ValueError(f"dpi must be in [72, 600], got {dpi}")

    doc = pdfium.PdfDocument(pdf_source)
    try:
        if page_number > len(doc):
            raise IndexError(f"page_number {page_number} out of range (1..{len(doc)})")
        page = doc[page_number - 1]
        try:
            bitmap = page.render(scale=dpi / 72.0)
            pil_image = bitmap.to_pil()
            return pil_image.convert("RGB")
        finally:
            page.close()
    finally:
        doc.close()

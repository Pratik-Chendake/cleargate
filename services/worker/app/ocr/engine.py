"""CPU OCR engine protocol, reading-order span assembly, and <0.80 amber review flagging.

Zero raw PII is ever logged from recognized spans.
"""

from __future__ import annotations

import logging
import statistics
from typing import Literal, Protocol, runtime_checkable

from PIL import Image

from app.ocr.models import (
    LOW_CONFIDENCE_THRESHOLD,
    AffineTransform2D,
    BBoxNormalized,
    OCRConfidenceFlag,
    OCRDetection,
    OCRPageResult,
    TextSpan,
)
from app.ocr.preprocess import map_quad_to_normalized_bbox

logger = logging.getLogger(__name__)


class EngineUnavailableError(RuntimeError):
    """Raised when an OCR backend binary or ONNX runtime dependency is unavailable."""


class OCRExecutionError(RuntimeError):
    """Raised when an OCR backend fails during inference."""


@runtime_checkable
class OCREngine(Protocol):
    """Uniform interface implemented by CPU OCR adapters (RapidOCR ONNX, Tesseract 5)."""

    @property
    def name(self) -> str:
        """Human-readable adapter identifier."""

    @property
    def source_tag(self) -> Literal["ocr_rapidocr", "ocr_tesseract"]:
        """Contract TextSpan.source literal."""

    def is_available(self) -> bool:
        """Return True if the runtime/binary is available in this environment."""

    def recognize(self, image: Image.Image, *, lang: str = "eng") -> list[OCRDetection]:
        """Run CPU OCR on a preprocessed RGB PIL image and return pixel-space detections."""


def _sort_detections_reading_order(
    mapped: list[tuple[OCRDetection, BBoxNormalized]],
) -> list[list[tuple[OCRDetection, BBoxNormalized]]]:
    """Group mapped detections into top-to-bottom visual lines, sorted left-to-right."""
    if not mapped:
        return []

    heights = [max(1e-4, bbox.y1 - bbox.y0) for _, bbox in mapped]
    median_h = statistics.median(heights)
    line_tol = max(0.008, median_h * 0.55)

    # Sort preliminarily by y_center then x0
    items = sorted(
        mapped,
        key=lambda pair: ((pair[1].y0 + pair[1].y1) * 0.5, pair[1].x0),
    )

    lines: list[list[tuple[OCRDetection, BBoxNormalized]]] = []
    line_y_centers: list[float] = []

    for pair in items:
        bbox = pair[1]
        y_mid = (bbox.y0 + bbox.y1) * 0.5
        if not lines:
            lines.append([pair])
            line_y_centers.append(y_mid)
            continue

        # Attach to closest existing line within tolerance (prefer most recent lines)
        placed = False
        for idx in range(len(lines) - 1, -1, -1):
            if abs(y_mid - line_y_centers[idx]) <= line_tol:
                lines[idx].append(pair)
                # Update running mean y-center for the line
                line_y_centers[idx] = sum(
                    (b.y0 + b.y1) * 0.5 for _, b in lines[idx]
                ) / float(len(lines[idx]))
                placed = True
                break
        if not placed:
            lines.append([pair])
            line_y_centers.append(y_mid)

    # Sort lines top-to-bottom, and tokens within each line left-to-right
    line_pairs = sorted(
        zip(line_y_centers, lines, strict=True),
        key=lambda lp: lp[0],
    )
    return [sorted(line, key=lambda pair: pair[1].x0) for _, line in line_pairs]


def flag_low_confidence_spans(
    spans: list[TextSpan],
    *,
    threshold: float = LOW_CONFIDENCE_THRESHOLD,
) -> list[OCRConfidenceFlag]:
    """Emit amber human-review flags for every OCR span below confidence threshold (<0.80)."""
    flags: list[OCRConfidenceFlag] = []
    for idx, span in enumerate(spans):
        if span.confidence < threshold:
            flags.append(
                OCRConfidenceFlag(
                    span_index=idx,
                    page_number=span.page_number,
                    char_start=span.char_start,
                    char_end=span.char_end,
                    bbox=span.bbox,
                    confidence=span.confidence,
                    threshold=threshold,
                    severity="amber",
                    reason="low_ocr_confidence",
                    requires_human_attention=True,
                )
            )
    return flags


def assemble_ocr_page_result(
    detections: list[OCRDetection],
    *,
    transform: AffineTransform2D,
    page_number: int,
    engine_source: Literal["ocr_rapidocr", "ocr_tesseract"],
    confidence_threshold: float = LOW_CONFIDENCE_THRESHOLD,
) -> OCRPageResult:
    """Map detections back to [0.0-1.0] page space, sort in reading order, and flag <0.80 spans."""
    mapped: list[tuple[OCRDetection, BBoxNormalized]] = []
    for det in detections:
        cleaned = det.text.strip()
        if not cleaned:
            continue
        norm_bbox = map_quad_to_normalized_bbox(det.quad, transform)
        cleaned_det = det.model_copy(update={"text": cleaned})
        mapped.append((cleaned_det, norm_bbox))

    lines = _sort_detections_reading_order(mapped)

    text_parts: list[str] = []
    spans: list[TextSpan] = []
    cursor = 0

    for line_idx, line in enumerate(lines):
        if line_idx > 0:
            text_parts.append("\n")
            cursor += 1
        for tok_idx, (det, norm_bbox) in enumerate(line):
            if tok_idx > 0:
                text_parts.append(" ")
                cursor += 1
            char_start = cursor
            char_end = char_start + len(det.text)
            text_parts.append(det.text)
            cursor = char_end

            spans.append(
                TextSpan(
                    page_number=page_number,
                    text=det.text,
                    char_start=char_start,
                    char_end=char_end,
                    bbox=norm_bbox,
                    source=engine_source,
                    confidence=round(max(0.0, min(1.0, det.confidence)), 6),
                )
            )

    page_text = "".join(text_parts)
    low_flags = flag_low_confidence_spans(spans, threshold=confidence_threshold)

    if spans:
        confs = [s.confidence for s in spans]
        mean_conf = round(sum(confs) / float(len(confs)), 6)
        min_conf = round(min(confs), 6)
    else:
        mean_conf = 1.0
        min_conf = 1.0

    requires_attention = len(low_flags) > 0
    review_status: Literal["ok", "amber_review"] = "amber_review" if requires_attention else "ok"

    logger.info(
        "ocr.assemble page=%d engine=%s spans=%d mean_conf=%.3f min_conf=%.3f low_flags=%d status=%s",
        page_number,
        engine_source,
        len(spans),
        mean_conf,
        min_conf,
        len(low_flags),
        review_status,
    )

    return OCRPageResult(
        page_number=page_number,
        engine_used=engine_source,
        page_text=page_text,
        spans=spans,
        mean_confidence=mean_conf,
        min_confidence=min_conf,
        low_confidence_flags=low_flags,
        requires_human_attention=requires_attention,
        review_status=review_status,
        transform=transform,
    )

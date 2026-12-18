"""Born-digital PDF extractor using pypdfium2 and pdfplumber (zero PyMuPDF/fitz)."""

from __future__ import annotations

import io
import logging
from dataclasses import dataclass
from typing import Any

import pdfplumber
import pypdfium2 as pdfium
from pdfminer.pdftypes import PDFException, resolve1

from app.extractors.base import MAX_DOCUMENT_PAGES, SpanDocumentBuilder, clamp_bbox
from app.extractors.exceptions import CorruptedDocumentError, PageLimitExceededError
from app.extractors.guards import MIME_PDF, sniff_mime_type
from app.schemas.contracts import NormalizedDocument, SpanSource

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _WordBox:
    text: str
    x0: float
    top: float
    x1: float
    bottom: float


@dataclass(frozen=True, slots=True)
class _LineSegment:
    text: str
    x0: float
    top: float
    x1: float
    bottom: float


def _group_words_into_segments(words: list[_WordBox]) -> list[_LineSegment]:
    """Group word boxes into visual horizontal line segments, splitting wide column gutters."""
    if not words:
        return []

    sorted_words = sorted(words, key=lambda w: (round(w.top, 1), w.x0))
    lines: list[list[_WordBox]] = []
    for word in sorted_words:
        placed = False
        for line in reversed(lines[-5:]):
            ref = line[0]
            y_overlap = min(ref.bottom, word.bottom) - max(ref.top, word.top)
            min_h = max(min(ref.bottom - ref.top, word.bottom - word.top), 1.0)
            if y_overlap >= 0.35 * min_h or abs(word.top - ref.top) <= 3.0:
                line.append(word)
                placed = True
                break
        if not placed:
            lines.append([word])

    segments: list[_LineSegment] = []
    for line in lines:
        line.sort(key=lambda w: w.x0)
        avg_char_w = sum(
            (w.x1 - w.x0) / max(len(w.text), 1) for w in line
        ) / max(len(line), 1)
        col_gap_threshold = max(24.0, avg_char_w * 4.5)

        current: list[_WordBox] = [line[0]]
        for nxt in line[1:]:
            prev = current[-1]
            if (nxt.x0 - prev.x1) > col_gap_threshold:
                segments.append(_merge_segment(current))
                current = [nxt]
            else:
                current.append(nxt)
        segments.append(_merge_segment(current))
    return segments


def _merge_segment(words: list[_WordBox]) -> _LineSegment:
    return _LineSegment(
        text=" ".join(w.text for w in words if w.text),
        x0=min(w.x0 for w in words),
        top=min(w.top for w in words),
        x1=max(w.x1 for w in words),
        bottom=max(w.bottom for w in words),
    )


def _xy_cut_sort(
    segments: list[_LineSegment],
    page_width: float,
    *,
    depth: int = 0,
) -> list[_LineSegment]:
    """Recursively sort line segments in reading order using column-first XY-cut splitting."""
    if len(segments) <= 1 or depth > 12:
        return sorted(segments, key=lambda s: (s.top, s.x0))

    # 1. Check for a clean vertical column gutter across the region first so multi-column
    # layouts (e.g. CVs, side-by-side Seller/Buyer blocks) stay contiguous per column.
    x_sorted = sorted(segments, key=lambda s: (s.x0, s.x1))
    min_gutter = max(18.0, page_width * 0.03)
    max_x1 = x_sorted[0].x1
    best_x_split: int | None = None
    best_x_gap = 0.0

    for idx in range(1, len(x_sorted)):
        seg = x_sorted[idx]
        gap = seg.x0 - max_x1
        if gap >= min_gutter and gap > best_x_gap:
            best_x_gap = gap
            best_x_split = idx
        max_x1 = max(max_x1, seg.x1)

    if best_x_split is not None:
        left = x_sorted[:best_x_split]
        right = x_sorted[best_x_split:]
        return _xy_cut_sort(left, page_width, depth=depth + 1) + _xy_cut_sort(
            right, page_width, depth=depth + 1
        )

    # 2. No global vertical gutter (e.g. full-width header/footer bridges columns) -> split at
    # the widest horizontal Y-gap to isolate bands, then recurse.
    y_sorted = sorted(segments, key=lambda s: (s.top, s.bottom))
    max_bottom = y_sorted[0].bottom
    best_y_split: int | None = None
    best_y_gap = 0.0
    for idx in range(1, len(y_sorted)):
        seg = y_sorted[idx]
        gap = seg.top - max_bottom
        if gap > 2.0 and gap > best_y_gap:
            best_y_gap = gap
            best_y_split = idx
        max_bottom = max(max_bottom, seg.bottom)

    if best_y_split is not None:
        upper = y_sorted[:best_y_split]
        lower = y_sorted[best_y_split:]
        return _xy_cut_sort(upper, page_width, depth=depth + 1) + _xy_cut_sort(
            lower, page_width, depth=depth + 1
        )

    return sorted(segments, key=lambda s: (s.top, s.x0))


def _is_invisible_char(char: dict[str, Any], page_w: float, page_h: float) -> bool:
    """Detect common hidden/invisible PDF text tricks (render mode 3, micro-font, off-page, white)."""
    if char.get("render_mode") == 3:
        return True
    size = char.get("size")
    if isinstance(size, (int, float)) and size < 0.8:
        return True
    x0 = float(char.get("x0", 0.0))
    x1 = float(char.get("x1", 0.0))
    top = float(char.get("top", 0.0))
    bottom = float(char.get("bottom", 0.0))
    if x1 < -2.0 or x0 > page_w + 2.0 or bottom < -2.0 or top > page_h + 2.0:
        return True
    color = char.get("non_stroking_color")
    return color in (1, 1.0, (1, 1, 1), (1.0, 1.0, 1.0), [1, 1, 1], [1.0, 1.0, 1.0])


def _inspect_pdf_hidden_layers(pdf: pdfplumber.PDF, builder: SpanDocumentBuilder) -> None:
    """Inspect PDF catalog, metadata, annotations, and chars for hidden layers."""
    if pdf.metadata and any(str(v).strip() for v in pdf.metadata.values() if v is not None):
        builder.add_hidden_layer("pdf_metadata_info")

    doc = getattr(pdf, "doc", None)
    catalog = getattr(doc, "catalog", None) if doc is not None else None
    if isinstance(catalog, dict):
        if "Metadata" in catalog:
            builder.add_hidden_layer("pdf_xmp_metadata")
        if "AcroForm" in catalog:
            builder.add_hidden_layer("pdf_acroform")
        if "OCProperties" in catalog:
            builder.add_hidden_layer("pdf_ocproperties")
        if "OpenAction" in catalog or "AA" in catalog:
            builder.add_hidden_layer("pdf_javascript")

        names_ref = catalog.get("Names")
        if names_ref is not None:
            try:
                names = resolve1(names_ref)
                if isinstance(names, dict):
                    if "JavaScript" in names:
                        builder.add_hidden_layer("pdf_javascript")
                    if "EmbeddedFiles" in names:
                        builder.add_hidden_layer("pdf_embedded_files")
            except (PDFException, TypeError, ValueError, KeyError) as exc:
                _LOGGER.debug("Skipping unresolvable PDF Names dictionary: %s", exc)

    for page in pdf.pages:
        if getattr(page, "annots", None):
            builder.add_hidden_layer("pdf_annotations")
        page_w = float(page.width or 1.0)
        page_h = float(page.height or 1.0)
        for char in getattr(page, "chars", ()):
            if _is_invisible_char(char, page_w, page_h):
                builder.add_hidden_layer("pdf_invisible_text")
                break


def _extract_pypdfium_fallback_segments(
    pdfium_page: pdfium.PdfPage,
    page_w: float,
    page_h: float,
) -> list[_LineSegment]:
    """Fallback native text extraction via pypdfium2 textpage when pdfplumber yields no words."""
    textpage = pdfium_page.get_textpage()
    try:
        raw_text = textpage.get_text_range()
        if not raw_text or not raw_text.strip():
            return []
        rect_count = textpage.count_rects()
        segments: list[_LineSegment] = []
        for rect_idx in range(rect_count):
            left, bottom, right, top = textpage.get_rect(rect_idx)
            # pypdfium2 uses bottom-left origin; convert to top-left origin.
            seg_text = textpage.get_text_bounded(left, bottom, right, top).strip()
            if not seg_text:
                continue
            segments.append(
                _LineSegment(
                    text=" ".join(seg_text.split()),
                    x0=left,
                    top=page_h - top,
                    x1=right,
                    bottom=page_h - bottom,
                )
            )
        if segments:
            return _xy_cut_sort(segments, page_w)
        cleaned = " ".join(raw_text.split())
        if cleaned:
            return [_LineSegment(text=cleaned, x0=0.0, top=0.0, x1=page_w, bottom=page_h)]
        return []
    finally:
        textpage.close()


class PdfExtractor:
    """Born-digital PDF adapter powered by pypdfium2 + pdfplumber."""

    supported_mime_types: tuple[str, ...] = (MIME_PDF,)

    def supports(self, mime_type: str) -> bool:
        return mime_type == MIME_PDF

    def extract(
        self,
        data: bytes,
        *,
        document_id: str,
        mime_type: str | None = None,
        filename: str | None = None,
    ) -> NormalizedDocument:
        detected = sniff_mime_type(
            data,
            filename=filename,
            expected_mime=mime_type or MIME_PDF,
        )

        try:
            pdfium_doc = pdfium.PdfDocument(data)
        except Exception as exc:
            raise CorruptedDocumentError(f"Failed to open PDF with pypdfium2: {exc}") from exc

        try:
            page_count = len(pdfium_doc)
            if page_count < 1:
                raise CorruptedDocumentError("PDF contains zero pages")
            if page_count > MAX_DOCUMENT_PAGES:
                raise PageLimitExceededError(
                    f"PDF page count {page_count} exceeds limit of {MAX_DOCUMENT_PAGES}"
                )

            builder = SpanDocumentBuilder(
                document_id=document_id,
                mime_type=detected,
                page_count=page_count,
            )

            try:
                plumber_ctx = pdfplumber.open(io.BytesIO(data))
            except Exception as exc:
                raise CorruptedDocumentError(f"Failed to open PDF with pdfplumber: {exc}") from exc

            with plumber_ctx as plumber_pdf:
                if len(plumber_pdf.pages) != page_count:
                    raise CorruptedDocumentError("PDF page count mismatch between parsers")

                _inspect_pdf_hidden_layers(plumber_pdf, builder)

                for page_idx, plumber_page in enumerate(plumber_pdf.pages):
                    page_num = page_idx + 1
                    pdfium_page = pdfium_doc[page_idx]
                    try:
                        p_w, p_h = pdfium_page.get_size()
                        page_w = float(plumber_page.width or p_w or 1.0)
                        page_h = float(plumber_page.height or p_h or 1.0)
                        if page_w <= 0.0:
                            page_w = 1.0
                        if page_h <= 0.0:
                            page_h = 1.0

                        raw_words = plumber_page.extract_words(
                            x_tolerance=2.5,
                            y_tolerance=3.0,
                            keep_blank_chars=False,
                            use_text_flow=False,
                        )
                        words = [
                            _WordBox(
                                text=str(w["text"]),
                                x0=float(w["x0"]),
                                top=float(w["top"]),
                                x1=float(w["x1"]),
                                bottom=float(w["bottom"]),
                            )
                            for w in raw_words
                            if str(w.get("text", "")).strip()
                        ]

                        if words:
                            segments = _xy_cut_sort(
                                _group_words_into_segments(words),
                                page_w,
                            )
                        else:
                            segments = _extract_pypdfium_fallback_segments(
                                pdfium_page,
                                page_w,
                                page_h,
                            )

                        for seg in segments:
                            bbox = clamp_bbox(
                                seg.x0 / page_w,
                                seg.top / page_h,
                                seg.x1 / page_w,
                                seg.bottom / page_h,
                            )
                            builder.add_span(
                                page_number=page_num,
                                text=seg.text,
                                bbox=bbox,
                                source=SpanSource.NATIVE_PDF,
                                confidence=1.0,
                            )
                    finally:
                        pdfium_page.close()

            return builder.build()
        finally:
            pdfium_doc.close()

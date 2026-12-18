"""Plain-text (and CSV text) extractor implementing DocumentAdapter."""

from __future__ import annotations

from app.extractors.base import SpanDocumentBuilder, sequential_vertical_bboxes
from app.extractors.exceptions import CorruptedDocumentError
from app.extractors.guards import MIME_CSV, MIME_TXT, sniff_mime_type
from app.schemas.contracts import NormalizedDocument, SpanSource

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@")


def _decode_text(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise CorruptedDocumentError(f"Invalid UTF-16 text encoding: {exc}") from exc
    if data.startswith(b"\xef\xbb\xbf"):
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise CorruptedDocumentError(f"Invalid UTF-8 BOM text encoding: {exc}") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class TxtExtractor:
    """Plain-text adapter emitting line-level spans with normalized bounding boxes."""

    supported_mime_types: tuple[str, ...] = (MIME_TXT, MIME_CSV)

    def supports(self, mime_type: str) -> bool:
        return mime_type in self.supported_mime_types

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
            expected_mime=mime_type,
        )
        decoded = _decode_text(data).replace("\r\n", "\n").replace("\r", "\n")
        lines = [line for line in decoded.split("\n") if line != ""]

        builder = SpanDocumentBuilder(
            document_id=document_id,
            mime_type=detected,
            page_count=1,
        )

        if detected == MIME_CSV:
            for line in lines:
                cells = line.split(",")
                if any(cell.lstrip().startswith(_FORMULA_PREFIXES) for cell in cells):
                    builder.add_hidden_layer("csv_formula_prefix")
                    break

        bboxes = sequential_vertical_bboxes(len(lines))
        for line, bbox in zip(lines, bboxes, strict=True):
            builder.add_span(
                page_number=1,
                text=line,
                bbox=bbox,
                source=SpanSource.TXT,
                confidence=1.0,
            )

        return builder.build()

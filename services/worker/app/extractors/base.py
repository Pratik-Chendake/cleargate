"""DocumentAdapter protocol and span-building utilities."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from app.extractors.exceptions import PageLimitExceededError
from app.schemas.contracts import (
    BBoxNormalized,
    NormalizedDocument,
    SpanSource,
    TextSpan,
)

MAX_DOCUMENT_PAGES: int = 100


@runtime_checkable
class DocumentAdapter(Protocol):
    """Protocol implemented by all zero-egress document extractors."""

    supported_mime_types: tuple[str, ...]

    def supports(self, mime_type: str) -> bool:
        """Return True if this adapter handles the given MIME type."""
        ...

    def extract(
        self,
        data: bytes,
        *,
        document_id: str,
        mime_type: str | None = None,
        filename: str | None = None,
    ) -> NormalizedDocument:
        """Parse document bytes into a contract-valid NormalizedDocument."""
        ...


@dataclass
class SpanDocumentBuilder:
    """Incrementally constructs full_text and TextSpan offsets without drift."""

    document_id: str
    mime_type: str
    page_count: int
    separator: str = "\n"
    _parts: list[str] = field(default_factory=list)
    _spans: list[TextSpan] = field(default_factory=list)
    _cursor: int = 0
    _hidden_layers: list[str] = field(default_factory=list)
    _hidden_seen: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.page_count < 1 or self.page_count > MAX_DOCUMENT_PAGES:
            raise PageLimitExceededError(
                f"Document page/sheet count {self.page_count} outside [1, {MAX_DOCUMENT_PAGES}]"
            )

    def add_hidden_layer(self, layer: str) -> None:
        """Record a unique hidden-content / metadata finding in insertion order."""
        if layer not in self._hidden_seen:
            self._hidden_seen.add(layer)
            self._hidden_layers.append(layer)

    def add_span(
        self,
        *,
        page_number: int,
        text: str,
        bbox: BBoxNormalized,
        source: SpanSource,
        confidence: float = 1.0,
    ) -> TextSpan | None:
        """Append a non-empty span and compute exact [char_start, char_end] offsets."""
        if not text:
            return None
        if self._parts:
            self._parts.append(self.separator)
            self._cursor += len(self.separator)
        start = self._cursor
        end = start + len(text)
        self._parts.append(text)
        self._cursor = end
        span = TextSpan(
            page_number=page_number,
            text=text,
            char_start=start,
            char_end=end,
            bbox=bbox,
            source=source,
            confidence=confidence,
        )
        self._spans.append(span)
        return span

    def build(self) -> NormalizedDocument:
        """Finalize and validate the NormalizedDocument contract model."""
        full_text = "".join(self._parts)
        return NormalizedDocument(
            document_id=self.document_id,
            mime_type=self.mime_type,
            page_count=self.page_count,
            full_text=full_text,
            spans=self._spans,
            hidden_layers_found=self._hidden_layers,
        )


def clamp_bbox(x0: float, y0: float, x1: float, y1: float) -> BBoxNormalized:
    """Clamp coordinates into normalized [0.0, 1.0] range with valid ordering."""
    nx0 = max(0.0, min(1.0, float(x0)))
    ny0 = max(0.0, min(1.0, float(y0)))
    nx1 = max(nx0, min(1.0, float(x1)))
    ny1 = max(ny0, min(1.0, float(y1)))
    return BBoxNormalized(
        x0=round(nx0, 6),
        y0=round(ny0, 6),
        x1=round(nx1, 6),
        y1=round(ny1, 6),
    )


def sequential_vertical_bboxes(count: int) -> list[BBoxNormalized]:
    """Generate non-overlapping normalized vertical slice boxes for flow documents."""
    if count <= 0:
        return []
    return [
        clamp_bbox(0.0, i / count, 1.0, (i + 1) / count)
        for i in range(count)
    ]

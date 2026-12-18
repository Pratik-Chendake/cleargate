"""Extractor registry and single entrypoint for document parsing."""

from __future__ import annotations

from app.extractors.base import DocumentAdapter
from app.extractors.exceptions import UnsupportedFileTypeError
from app.extractors.guards import MIME_DOCX, MIME_PDF, MIME_XLSX, sniff_mime_type
from app.extractors.ooxml_extractor import DocxExtractor, XlsxExtractor
from app.extractors.pdf_extractor import PdfExtractor
from app.extractors.txt_extractor import TxtExtractor
from app.schemas.contracts import NormalizedDocument


class ExtractorRegistry:
    """Dispatches pre-flight validated documents to the appropriate DocumentAdapter."""

    def __init__(self, adapters: list[DocumentAdapter] | None = None) -> None:
        self._adapters: list[DocumentAdapter] = adapters or [
            PdfExtractor(),
            DocxExtractor(),
            XlsxExtractor(),
            TxtExtractor(),
        ]

    def get_adapter(self, mime_type: str) -> DocumentAdapter:
        for adapter in self._adapters:
            if adapter.supports(mime_type):
                return adapter
        raise UnsupportedFileTypeError(f"No extractor registered for MIME type '{mime_type}'")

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
        adapter = self.get_adapter(detected)
        return adapter.extract(
            data,
            document_id=document_id,
            mime_type=detected,
            filename=filename,
        )


_DEFAULT_REGISTRY = ExtractorRegistry()


def extract_document(
    data: bytes,
    *,
    document_id: str,
    mime_type: str | None = None,
    filename: str | None = None,
) -> NormalizedDocument:
    """Run pre-flight guards and extract a document into a NormalizedDocument."""
    return _DEFAULT_REGISTRY.extract(
        data,
        document_id=document_id,
        mime_type=mime_type,
        filename=filename,
    )


__all__ = [
    "MIME_DOCX",
    "MIME_PDF",
    "MIME_XLSX",
    "ExtractorRegistry",
    "extract_document",
]

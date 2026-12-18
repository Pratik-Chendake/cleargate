"""Document parsing, pre-flight security guards, and DocumentAdapter implementations."""

from app.extractors.base import MAX_DOCUMENT_PAGES, DocumentAdapter, SpanDocumentBuilder
from app.extractors.exceptions import (
    CorruptedDocumentError,
    ExtractionError,
    MagicByteMismatchError,
    PageLimitExceededError,
    UnsupportedFileTypeError,
    XMLDepthExceededError,
    XXEVulnerabilityError,
    ZipBombError,
)
from app.extractors.guards import (
    MAX_COMPRESSION_RATIO,
    MAX_UNCOMPRESSED_BYTES,
    MAX_XML_DEPTH,
    MAX_ZIP_ENTRIES,
    MIME_CSV,
    MIME_DOCX,
    MIME_PDF,
    MIME_TXT,
    MIME_XLSX,
    ZipPreflightResult,
    inspect_and_load_zip,
    safe_parse_xml,
    sniff_mime_type,
)
from app.extractors.ooxml_extractor import DocxExtractor, OoxmlExtractor, XlsxExtractor
from app.extractors.pdf_extractor import PdfExtractor
from app.extractors.registry import ExtractorRegistry, extract_document
from app.extractors.txt_extractor import TxtExtractor

__all__ = [
    "MAX_COMPRESSION_RATIO",
    "MAX_DOCUMENT_PAGES",
    "MAX_UNCOMPRESSED_BYTES",
    "MAX_XML_DEPTH",
    "MAX_ZIP_ENTRIES",
    "MIME_CSV",
    "MIME_DOCX",
    "MIME_PDF",
    "MIME_TXT",
    "MIME_XLSX",
    "CorruptedDocumentError",
    "DocumentAdapter",
    "DocxExtractor",
    "ExtractionError",
    "ExtractorRegistry",
    "MagicByteMismatchError",
    "OoxmlExtractor",
    "PageLimitExceededError",
    "PdfExtractor",
    "SpanDocumentBuilder",
    "TxtExtractor",
    "UnsupportedFileTypeError",
    "XMLDepthExceededError",
    "XXEVulnerabilityError",
    "XlsxExtractor",
    "ZipBombError",
    "ZipPreflightResult",
    "extract_document",
    "inspect_and_load_zip",
    "safe_parse_xml",
    "sniff_mime_type",
]

"""Typed extraction and pre-flight security exceptions (zero raw PII in messages)."""

from __future__ import annotations


class ExtractionError(Exception):
    """Base error raised during document pre-flight validation or extraction."""

    code: str = "DOC_EXTRACTION_FAILED"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        if code is not None:
            self.code = code
        super().__init__(message)


class UnsupportedFileTypeError(ExtractionError):
    """Raised when a document's MIME type or magic signature is unsupported."""

    code = "DOC_UNSUPPORTED_TYPE"


class MagicByteMismatchError(ExtractionError):
    """Raised when file magic bytes disagree with the claimed MIME type or filename."""

    code = "DOC_MAGIC_BYTE_MISMATCH"


class ZipBombError(ExtractionError):
    """Raised when an archive breaches entry count, uncompressed size, or ratio limits."""

    code = "DOC_ZIP_BOMB_DETECTED"


class XMLDepthExceededError(ExtractionError):
    """Raised when XML element nesting exceeds the configured depth cap."""

    code = "DOC_XML_DEPTH_EXCEEDED"


class XXEVulnerabilityError(ExtractionError):
    """Raised when XML contains DOCTYPE, entity declarations, or external references."""

    code = "DOC_XXE_BLOCKED"


class PageLimitExceededError(ExtractionError):
    """Raised when a document exceeds the maximum supported page/sheet limit (100)."""

    code = "DOC_PAGE_LIMIT_EXCEEDED"


class CorruptedDocumentError(ExtractionError):
    """Raised when a document container or stream cannot be parsed safely."""

    code = "DOC_CORRUPT"

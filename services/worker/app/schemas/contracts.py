"""Pydantic v2 models matching contracts/worker_schemas.json."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SpanSource(StrEnum):
    """Allowed provenance values for extracted or OCR'd text spans."""

    NATIVE_PDF = "native_pdf"
    OCR_TESSERACT = "ocr_tesseract"
    OCR_RAPIDOCR = "ocr_rapidocr"
    DOCX_BODY = "docx_body"
    DOCX_REVISION = "docx_revision"
    DOCX_COMMENT = "docx_comment"
    DOCX_HEADER_FOOTER = "docx_header_footer"
    XLSX_CELL = "xlsx_cell"
    XLSX_HIDDEN_SHEET = "xlsx_hidden_sheet"
    XLSX_COMMENT = "xlsx_comment"
    TXT = "txt"


class RedactionAction(StrEnum):
    """Supported redaction/sanitization actions."""

    REDACT = "REDACT"
    MASK_LAST4 = "MASK_LAST4"
    PSEUDONYMIZE = "PSEUDONYMIZE"
    IGNORE = "IGNORE"


class BBoxNormalized(BaseModel):
    """Normalized [0.0, 1.0] page-relative bounding box."""

    model_config = ConfigDict(extra="forbid")

    x0: float = Field(ge=0.0, le=1.0)
    y0: float = Field(ge=0.0, le=1.0)
    x1: float = Field(ge=0.0, le=1.0)
    y1: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_order(self) -> BBoxNormalized:
        if self.x1 < self.x0 or self.y1 < self.y0:
            raise ValueError(
                f"Invalid bounding box coordinates: ({self.x0}, {self.y0}, {self.x1}, {self.y1})"
            )
        return self


class TextSpan(BaseModel):
    """Single layout-sorted extracted text span with normalized bounding box."""

    model_config = ConfigDict(extra="forbid")

    page_number: int = Field(ge=1)
    text: str
    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)
    bbox: BBoxNormalized
    source: SpanSource
    confidence: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_offsets(self) -> TextSpan:
        if self.char_end < self.char_start:
            raise ValueError(
                f"char_end ({self.char_end}) must be >= char_start ({self.char_start})"
            )
        return self


class NormalizedDocument(BaseModel):
    """Canonical normalized output of all document extractors."""

    model_config = ConfigDict(extra="forbid")

    document_id: str
    mime_type: str
    page_count: int = Field(ge=1, le=100)
    full_text: str
    spans: list[TextSpan]
    hidden_layers_found: list[str]


class DetectedEntityCandidate(BaseModel):
    """Zero-raw-PII candidate entity emitted by detection pipeline."""

    model_config = ConfigDict(extra="forbid")

    entity_type: str
    detector_source: str
    confidence: float = Field(ge=0.0, le=1.0)
    page_number: int = Field(ge=1)
    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)
    bbox: BBoxNormalized
    masked_preview: str
    value_hmac: str
    recommended_action: RedactionAction
    requires_human_attention: bool

    @model_validator(mode="after")
    def _validate_offsets(self) -> DetectedEntityCandidate:
        if self.char_end < self.char_start:
            raise ValueError(
                f"char_end ({self.char_end}) must be >= char_start ({self.char_start})"
            )
        return self


class RedactionDecision(BaseModel):
    """Human-approved or policy-approved redaction box instruction."""

    model_config = ConfigDict(extra="forbid")

    entity_id: str | None = None
    page_number: int = Field(ge=1)
    bbox: BBoxNormalized
    entity_type: str
    action: RedactionAction
    masked_replacement: str | None = None
    label_text: str | None = None
    is_manual_box: bool


class VerificationReport(BaseModel):
    """Post-export fail-closed forensic leak verification result."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    residual_matches: int = Field(ge=0)
    metadata_stripped: bool
    hidden_layers_stripped: bool
    ocr_recheck_passed: bool
    errors: list[str]


class RedactionOutput(BaseModel):
    """Final output artifact descriptor and verification envelope."""

    model_config = ConfigDict(extra="forbid")

    output_path: str
    output_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    pages_rasterized: list[Annotated[int, Field(ge=1)]]
    entity_counts: dict[str, Annotated[int, Field(ge=0)]]
    verification: VerificationReport


__all__ = [
    "BBoxNormalized",
    "DetectedEntityCandidate",
    "NormalizedDocument",
    "RedactionAction",
    "RedactionDecision",
    "RedactionOutput",
    "SpanSource",
    "TextSpan",
    "VerificationReport",
]

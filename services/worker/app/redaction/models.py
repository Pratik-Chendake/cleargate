"""Data models, exceptions, and helpers for forensic PDF and TXT redaction.

Matches the frozen IPC contracts in ``contracts/worker_schemas.json`` with
strict validation and zero raw PII persistence.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

RedactionAction = Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]
AadhaarMode = Literal["mask_last4", "redact"]
CompressionMode = Literal["auto", "jpeg", "flate", "png", "ccitt"]

_LAST4_DIGITS_RE = re.compile(r"(\d{4})\s*$")


class ForensicRedactionError(Exception):
    """Base exception for forensic sanitization failures."""

    error_code: str = "DOC_REDACTION_FAILED"

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        if error_code is not None:
            self.error_code = error_code


class ForensicVerificationError(ForensicRedactionError):
    """Raised when post-export structural or residual-text checks fail."""

    error_code: str = "DOC_REDACTION_VERIFICATION_FAILED"


class BBoxNormalized(BaseModel):
    """Normalized page bounding box in [0.0, 1.0] top-left origin coordinates."""

    model_config = ConfigDict(extra="forbid")

    x0: float = Field(ge=0.0, le=1.0)
    y0: float = Field(ge=0.0, le=1.0)
    x1: float = Field(ge=0.0, le=1.0)
    y1: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_bounds(self) -> BBoxNormalized:
        if self.x1 < self.x0:
            raise ValueError("bbox x1 must be >= x0")
        if self.y1 < self.y0:
            raise ValueError("bbox y1 must be >= y0")
        return self


class RedactionDecision(BaseModel):
    """Contract-aligned redaction instruction for a PDF region or entity."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    entity_id: str | None = None
    page_number: int = Field(ge=1)
    bbox: BBoxNormalized
    entity_type: str = Field(min_length=1)
    action: RedactionAction
    masked_replacement: str | None = None
    label_text: str | None = None
    is_manual_box: bool


class TextRedactionSpan(BaseModel):
    """Character-offset redaction instruction for plain-text documents."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)
    entity_type: str = Field(min_length=1)
    action: RedactionAction
    masked_replacement: str | None = None
    label_text: str | None = None
    pseudonym: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_offsets(self) -> TextRedactionSpan:
        if self.char_end < self.char_start:
            raise ValueError("char_end must be >= char_start")
        return self


class PdfCompressionConfig(BaseModel):
    """Tuning parameters for 300-DPI bitmap raster burn-in and stream encoding."""

    model_config = ConfigDict(extra="forbid")

    dpi: int = Field(default=300, ge=72, le=600)
    padding_pt: float = Field(default=2.0, ge=0.0, le=20.0)
    compression: CompressionMode = "auto"
    jpeg_quality: int = Field(default=85, ge=30, le=98)
    flate_compress_level: int = Field(default=6, ge=0, le=9)
    png_compress_level: int = Field(default=6, ge=0, le=9)
    grayscale_threshold_unique_colors: int = Field(default=256, ge=2)
    bilevel_auto_detect: bool = True


class PdfSanitizeOptions(BaseModel):
    """Execution options for forensic PDF sanitization."""

    model_config = ConfigDict(extra="forbid")

    paranoid_rasterize_all_pages: bool = False
    aadhaar_mode: AadhaarMode = "mask_last4"
    burn_labels: bool = True
    blackout_hex: str = Field(default="#000000", pattern=r"^#[0-9A-Fa-f]{6}$")
    text_hex: str = Field(default="#FFFFFF", pattern=r"^#[0-9A-Fa-f]{6}$")
    compression: PdfCompressionConfig = Field(default_factory=PdfCompressionConfig)
    strip_metadata: bool = True
    strip_hidden_structures: bool = True


class TxtRedactionOptions(BaseModel):
    """Execution options for deterministic plain-text redaction."""

    model_config = ConfigDict(extra="forbid")

    aadhaar_mode: AadhaarMode = "mask_last4"
    burn_labels: bool = True
    redaction_fallback: str = "[REDACTED]"
    encoding: str = "utf-8"


class VerificationReport(BaseModel):
    """Contract-aligned post-export verification summary."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    residual_matches: int = Field(ge=0)
    metadata_stripped: bool
    hidden_layers_stripped: bool
    ocr_recheck_passed: bool
    errors: list[str] = Field(default_factory=list)


class RedactionOutput(BaseModel):
    """Contract-aligned output metadata for a sanitized document."""

    model_config = ConfigDict(extra="forbid")

    output_path: str
    output_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    pages_rasterized: list[int]
    entity_counts: dict[str, int]
    verification: VerificationReport

    @model_validator(mode="after")
    def _validate_counts_and_pages(self) -> RedactionOutput:
        if any(page < 1 for page in self.pages_rasterized):
            raise ValueError("pages_rasterized entries must be >= 1")
        if any(count < 0 for count in self.entity_counts.values()):
            raise ValueError("entity_counts values must be >= 0")
        return self


class TxtRedactionResult(BaseModel):
    """Structured output returned by deterministic TXT redaction."""

    model_config = ConfigDict(extra="forbid")

    output_path: str | None = None
    output_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    redacted_text: str
    applied_count: int = Field(ge=0)
    ignored_count: int = Field(ge=0)
    entity_counts: dict[str, int]


def coerce_decision(item: RedactionDecision | BaseModel | Mapping[str, Any]) -> RedactionDecision:
    """Coerce a mapping or duck-typed Pydantic schema into ``RedactionDecision``."""
    if isinstance(item, RedactionDecision):
        return item
    if isinstance(item, BaseModel):
        return RedactionDecision.model_validate(item.model_dump())
    return RedactionDecision.model_validate(dict(item))


def coerce_text_span(item: TextRedactionSpan | BaseModel | Mapping[str, Any]) -> TextRedactionSpan:
    """Coerce a mapping or duck-typed Pydantic schema into ``TextRedactionSpan``."""
    if isinstance(item, TextRedactionSpan):
        return item
    if isinstance(item, BaseModel):
        return TextRedactionSpan.model_validate(item.model_dump())
    return TextRedactionSpan.model_validate(dict(item))


def normalize_uidai_mask(masked_or_tail: str | None) -> str:
    """Format an already-masked Aadhaar reference in UIDAI ``XXXX XXXX 1234`` style.

    Never returns more than the trailing 4 digits. Falls back to
    ``[AADHAAR REDACTED]`` when 4 trailing digits cannot be identified.
    """
    if not masked_or_tail:
        return "[AADHAAR REDACTED]"
    stripped = masked_or_tail.strip()
    match = _LAST4_DIGITS_RE.search(stripped)
    if not match:
        return "[AADHAAR REDACTED]"
    return f"XXXX XXXX {match.group(1)}"

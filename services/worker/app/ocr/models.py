"""Pydantic v2 models and constants for OCR, page triage, and image preprocessing."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

LOW_CONFIDENCE_THRESHOLD: float = 0.80
DEFAULT_MAX_IMAGE_PIXELS: int = 40_000_000  # ~40 MP cap against decompression bombs
DEFAULT_MAX_IMAGE_BYTES: int = 50 * 1024 * 1024  # 50 MiB raw encoded image cap
DEFAULT_MAX_DIMENSION: int = 2048  # >2K threshold
DEFAULT_DOWNSCALE_TARGET_DIM: int = 2048  # 1080p-2K target long edge
MIN_DOWNSCALE_DIM: int = 1080
MAX_DOWNSCALE_DIM: int = 2048


class BBoxNormalized(BaseModel):
    """Normalized page bounding box in [0.0, 1.0] top-left origin coordinates."""

    model_config = ConfigDict(extra="forbid")

    x0: float = Field(ge=0.0, le=1.0)
    y0: float = Field(ge=0.0, le=1.0)
    x1: float = Field(ge=0.0, le=1.0)
    y1: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_order(self) -> BBoxNormalized:
        if self.x1 < self.x0:
            raise ValueError(f"x1 ({self.x1}) must be >= x0 ({self.x0})")
        if self.y1 < self.y0:
            raise ValueError(f"y1 ({self.y1}) must be >= y0 ({self.y0})")
        return self


SpanSource = Literal[
    "native_pdf",
    "ocr_tesseract",
    "ocr_rapidocr",
    "docx_body",
    "docx_revision",
    "docx_comment",
    "docx_header_footer",
    "xlsx_cell",
    "xlsx_hidden_sheet",
    "xlsx_comment",
    "txt",
]


class TextSpan(BaseModel):
    """Contract-compatible text span matching contracts/worker_schemas.json."""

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
            raise ValueError(f"char_end ({self.char_end}) must be >= char_start ({self.char_start})")
        return self


class PageTriageDecision(StrEnum):
    """Routing decision for a single PDF or image page."""

    NATIVE_TEXT = "native_text"
    OCR_REQUIRED = "ocr_required"
    HYBRID_OCR = "hybrid_ocr"


class PageTriageMetrics(BaseModel):
    """Structural metrics used to classify a page as native vs OCR (zero PII)."""

    model_config = ConfigDict(extra="forbid")

    page_number: int = Field(ge=1)
    page_width_pts: float = Field(gt=0.0)
    page_height_pts: float = Field(gt=0.0)
    native_char_count: int = Field(ge=0)
    alnum_char_count: int = Field(ge=0)
    garbled_char_ratio: float = Field(ge=0.0, le=1.0)
    image_count: int = Field(ge=0)
    image_area_ratio: float = Field(ge=0.0, le=1.0)
    has_embedded_fonts: bool = True


class PageTriageResult(BaseModel):
    """Outcome of page-level native vs OCR triage."""

    model_config = ConfigDict(extra="forbid")

    page_number: int = Field(ge=1)
    decision: PageTriageDecision
    reasons: list[str] = Field(default_factory=list)
    metrics: PageTriageMetrics

    @property
    def needs_ocr(self) -> bool:
        """Return True if OCR should run on this page."""
        return self.decision in (PageTriageDecision.OCR_REQUIRED, PageTriageDecision.HYBRID_OCR)


class AffineTransform2D(BaseModel):
    """3x3 homogeneous affine matrix pair mapping between original and preprocessed pixels.

    forward_matrix maps original pixel (x, y, 1)^T -> preprocessed pixel (x', y', 1)^T.
    inverse_matrix maps preprocessed pixel (x', y', 1)^T -> original pixel (x, y, 1)^T.
    """

    model_config = ConfigDict(extra="forbid")

    original_width: int = Field(ge=1)
    original_height: int = Field(ge=1)
    processed_width: int = Field(ge=1)
    processed_height: int = Field(ge=1)
    scale_x: float = Field(gt=0.0)
    scale_y: float = Field(gt=0.0)
    skew_angle_deg: float = 0.0
    forward_matrix: tuple[
        tuple[float, float, float],
        tuple[float, float, float],
        tuple[float, float, float],
    ]
    inverse_matrix: tuple[
        tuple[float, float, float],
        tuple[float, float, float],
        tuple[float, float, float],
    ]


class ImageSafetyConfig(BaseModel):
    """Safety guard limits for untrusted image decoding."""

    model_config = ConfigDict(extra="forbid")

    max_image_pixels: int = Field(default=DEFAULT_MAX_IMAGE_PIXELS, ge=1_000_000, le=100_000_000)
    max_file_bytes: int = Field(default=DEFAULT_MAX_IMAGE_BYTES, ge=1024)
    allowed_formats: tuple[str, ...] = ("PNG", "JPEG", "TIFF", "BMP", "WEBP", "PPM")


class PreprocessConfig(BaseModel):
    """Configuration for >2K downscale, contrast normalization, and deskewing."""

    model_config = ConfigDict(extra="forbid")

    max_dimension: int = Field(default=DEFAULT_MAX_DIMENSION, ge=MIN_DOWNSCALE_DIM)
    downscale_target_dim: int = Field(
        default=DEFAULT_DOWNSCALE_TARGET_DIM,
        ge=MIN_DOWNSCALE_DIM,
        le=MAX_DOWNSCALE_DIM,
    )
    enable_contrast_normalization: bool = True
    autocontrast_cutoff: float = Field(default=0.5, ge=0.0, le=5.0)
    enable_sharpen: bool = True
    enable_deskew: bool = True
    max_skew_deg: float = Field(default=15.0, gt=0.0, le=45.0)
    min_skew_deg: float = Field(default=0.35, ge=0.0, le=5.0)


class OCRDetection(BaseModel):
    """Single detection emitted by an OCR engine in preprocessed image pixel space."""

    model_config = ConfigDict(extra="forbid")

    text: str
    confidence: float = Field(ge=0.0, le=1.0)
    quad: tuple[
        tuple[float, float],
        tuple[float, float],
        tuple[float, float],
        tuple[float, float],
    ]
    source: Literal["ocr_rapidocr", "ocr_tesseract"]


class OCRConfidenceFlag(BaseModel):
    """Amber human-review flag emitted when OCR span confidence < 0.80 (zero raw PII)."""

    model_config = ConfigDict(extra="forbid")

    span_index: int = Field(ge=0)
    page_number: int = Field(ge=1)
    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)
    bbox: BBoxNormalized
    confidence: float = Field(ge=0.0, le=1.0)
    threshold: float = Field(default=LOW_CONFIDENCE_THRESHOLD, ge=0.0, le=1.0)
    severity: Literal["amber"] = "amber"
    reason: Literal["low_ocr_confidence"] = "low_ocr_confidence"
    requires_human_attention: bool = True


class OCRPageResult(BaseModel):
    """Complete OCR output for a single page including confidence audit flags."""

    model_config = ConfigDict(extra="forbid")

    page_number: int = Field(ge=1)
    engine_used: Literal["ocr_rapidocr", "ocr_tesseract"]
    page_text: str
    spans: list[TextSpan] = Field(default_factory=list)
    mean_confidence: float = Field(ge=0.0, le=1.0)
    min_confidence: float = Field(ge=0.0, le=1.0)
    low_confidence_flags: list[OCRConfidenceFlag] = Field(default_factory=list)
    requires_human_attention: bool = False
    review_status: Literal["ok", "amber_review"] = "ok"
    transform: AffineTransform2D

"""Pydantic schemas for documents, entity review, sanitization, and certificates."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from app.storage.service import ALLOWED_MIME_TYPES

EntityAction = Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]
OutputFormat = Literal["pdf", "docx", "xlsx", "txt"]


class NormalizedBBox(BaseModel):
    """Normalized [0.0, 1.0] page bounding box matching contracts/openapi.yaml."""

    x0: float = Field(ge=0.0, le=1.0)
    y0: float = Field(ge=0.0, le=1.0)
    x1: float = Field(ge=0.0, le=1.0)
    y1: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_order(self) -> NormalizedBBox:
        if self.x1 <= self.x0 or self.y1 <= self.y0:
            raise ValueError("Bounding box must satisfy x0 < x1 and y0 < y1")
        return self


class UploadInitRequest(BaseModel):
    """Request body for POST /documents/uploads."""

    filename: str = Field(min_length=1, max_length=255)
    mime_type: str
    byte_size: int = Field(ge=1)
    sha256_hex: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    page_count_estimate: int = Field(default=1, ge=1, le=100)
    doc_category: str = Field(default="general", max_length=64)

    @field_validator("mime_type")
    @classmethod
    def _validate_mime(cls, v: str) -> str:
        if v not in ALLOWED_MIME_TYPES:
            raise ValueError(f"Unsupported MIME type: {v}")
        return v


class UploadInitResponse(BaseModel):
    """Response for POST /documents/uploads."""

    doc_id: UUID
    version_id: UUID
    object_key: str
    upload_url: str
    method: Literal["PUT"] = "PUT"
    headers: dict[str, str]
    expires_in_seconds: int


class FinalizeDocumentRequest(BaseModel):
    """Optional metadata on POST /documents/{doc_id}/finalize."""

    page_count: int = Field(default=1, ge=1, le=100)


class FinalizeDocumentResponse(BaseModel):
    """Response for POST /documents/{doc_id}/finalize."""

    doc_id: UUID
    version_id: UUID
    job_id: str
    status: str


class DocumentVersionSummary(BaseModel):
    """Document version summary (zero raw PII)."""

    id: UUID
    version_number: int
    kind: Literal["ORIGINAL", "SANITIZED"]
    mime_type: str
    byte_size: int
    sha256_hex: str
    page_count: int
    storage_object_key: str
    created_at: datetime


class DocumentSummary(BaseModel):
    """Document list item."""

    id: UUID
    organization_id: UUID
    filename: str
    mime_type: str
    doc_category: str
    status: str
    page_count: int
    byte_size: int
    created_at: datetime
    updated_at: datetime


class DocumentListResponse(BaseModel):
    """Cursor-paginated document list."""

    items: list[DocumentSummary]
    next_cursor: str | None = None


class DocumentDetailResponse(BaseModel):
    """Response for GET /documents/{doc_id}."""

    document: DocumentSummary
    versions: list[DocumentVersionSummary]
    entity_count: int
    manual_box_count: int


class PreviewUrlResponse(BaseModel):
    """Response for GET /documents/{doc_id}/preview-url."""

    doc_id: UUID
    version_id: UUID
    url: str
    expires_in_seconds: int


class EntityItem(BaseModel):
    """Detected entity span matching contracts/openapi.yaml EntityItem (zero raw PII)."""

    id: str
    entity_type: str
    detector_source: str
    confidence: float = Field(ge=0.0, le=1.0)
    page_number: int = Field(ge=1)
    bbox: NormalizedBBox
    masked_preview: str
    recommended_action: EntityAction
    user_action_override: EntityAction | None = None
    requires_human_attention: bool


class EntityListResponse(BaseModel):
    """Response for GET /documents/{doc_id}/entities matching contracts/openapi.yaml."""

    document_id: str
    version_id: str
    doc_category: str
    items: list[EntityItem]
    next_cursor: str | None = None


class OverrideEntityRequest(BaseModel):
    """Request body for PATCH /documents/{doc_id}/entities/{entity_id}."""

    action: EntityAction


class CreateManualBoxRequest(BaseModel):
    """Request body for POST /documents/{doc_id}/manual-boxes."""

    page_number: int = Field(ge=1, le=100)
    bbox: NormalizedBBox
    entity_type: str = Field(default="MANUAL_REDACTION", max_length=64)
    action: Literal["REDACT", "MASK_LAST4"] = "REDACT"
    label_text: str | None = Field(default=None, max_length=64)


class ManualBoxItem(BaseModel):
    """Stored manual redaction rectangle."""

    id: UUID
    document_id: UUID
    page_number: int
    bbox: NormalizedBBox
    entity_type: str
    action: Literal["REDACT", "MASK_LAST4"]
    label_text: str | None = None
    created_by: UUID
    created_at: datetime


class SanitizeRequest(BaseModel):
    """Request body for POST /documents/{doc_id}/sanitize matching contracts/openapi.yaml."""

    policy_id: str
    output_format: OutputFormat
    paranoid_rasterize_all_pages: bool = False
    aadhaar_mode: Literal["mask_last4", "redact"] = "mask_last4"
    burn_labels: bool = True
    include_certificate: bool = True
    approval_id: str | None = None


class RedactionDecisionSchema(BaseModel):
    """Worker contract matching contracts/worker_schemas.json#/$defs/RedactionDecision."""

    entity_id: str | None = None
    page_number: int = Field(ge=1)
    bbox: NormalizedBBox
    entity_type: str
    action: EntityAction
    masked_replacement: str | None = None
    label_text: str | None = None
    is_manual_box: bool


class VerificationReportSchema(BaseModel):
    """Worker contract matching contracts/worker_schemas.json#/$defs/VerificationReport."""

    passed: bool
    residual_matches: int = Field(ge=0)
    metadata_stripped: bool
    hidden_layers_stripped: bool
    ocr_recheck_passed: bool
    errors: list[str] = Field(default_factory=list)


class SanitizationCertificate(BaseModel):
    """Zero-PII tamper-evident Sanitization Certificate."""

    schema_version: str = "1.0"
    certificate_id: UUID
    organization_id: UUID
    document_id: UUID
    operation_id: UUID
    policy_id: str
    policy_name: str
    policy_version: int
    compliance_profile: str
    source_sha256: str
    output_sha256: str
    output_format: OutputFormat
    pages_rasterized: list[int]
    entity_counts: dict[str, int]
    manual_boxes_count: int
    verification: VerificationReportSchema
    residency_region: str = "IN-BLR1"
    issued_at: datetime
    certificate_sha256: str


class SanitizeAcceptedResponse(BaseModel):
    """Response for POST /documents/{doc_id}/sanitize (202 Accepted)."""

    op_id: UUID
    doc_id: UUID
    job_id: str
    status: str
    policy_id: str
    decision_count: int


class SanitizationStatusResponse(BaseModel):
    """Response for GET /documents/{doc_id}/sanitizations/{op_id}."""

    op_id: UUID
    doc_id: UUID
    status: Literal["QUEUED", "RUNNING", "COMPLETED", "FAILED"]
    output_format: OutputFormat
    output_sha256: str | None = None
    download_url: str | None = None
    expires_in_seconds: int | None = None
    verification: VerificationReportSchema | None = None
    certificate: SanitizationCertificate | None = None
    certificate_pdf_url: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime
    completed_at: datetime | None = None

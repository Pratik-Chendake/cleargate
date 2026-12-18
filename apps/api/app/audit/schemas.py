"""Schemas for zero-PII hash-chained audit events and DPDP compliance exports."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class AuditEventItem(BaseModel):
    """Public representation of a hash-chained zero-PII audit event."""

    id: UUID
    organization_id: UUID
    seq: int = Field(ge=1)
    event_type: str
    actor_user_id: UUID | None = None
    resource_type: str
    resource_id: str | None = None
    request_id: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    event_hash: str
    created_at: datetime


class AuditEventListResponse(BaseModel):
    """Cursor-paginated audit events response."""

    items: list[AuditEventItem]
    next_cursor: str | None = None
    chain_valid: bool = True


class ChainVerificationResult(BaseModel):
    """Result of verifying an organization's audit hash chain."""

    valid: bool
    checked_count: int
    head_seq: int
    head_hash: str
    broken_at_seq: int | None = None


class AuditExportRequest(BaseModel):
    """Request parameters for DPDP compliance audit bundle export."""

    start_at: datetime | None = None
    end_at: datetime | None = None
    include_chain_proof: bool = True


class AuditExportResponse(BaseModel):
    """Response for POST /audit/exports."""

    export_id: UUID
    organization_id: UUID
    event_count: int
    chain_verification: ChainVerificationResult
    bundle_sha256: str
    download_url: str
    expires_in_seconds: int
    created_at: datetime

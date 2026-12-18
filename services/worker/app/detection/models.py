"""Pydantic models and protocols for worker-side PII detection.

Re-exports shared contract models from ``app.schemas.contracts`` (matching
``contracts/worker_schemas.json``) and defines ephemeral internal detection
structures with strict zero-raw-PII representation guarantees.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from app.schemas.contracts import (
    BBoxNormalized,
    DetectedEntityCandidate,
    NormalizedDocument,
    RedactionAction,
    SpanSource,
    TextSpan,
)

RecommendedAction = RedactionAction


class EntityType(StrEnum):
    """Canonical PII / secret entity types produced by Tier-0 and ONNX detectors."""

    AADHAAR = "AADHAAR"
    PAN = "PAN"
    GSTIN = "GSTIN"
    IFSC = "IFSC"
    UPI_VPA = "UPI_VPA"
    IN_MOBILE = "IN_MOBILE"
    CREDIT_CARD = "CREDIT_CARD"
    EMAIL = "EMAIL"
    IP_ADDRESS = "IP_ADDRESS"
    API_KEY = "API_KEY"
    JWT = "JWT"
    PERSON_NAME = "PERSON_NAME"
    ORGANIZATION = "ORGANIZATION"
    ADDRESS = "ADDRESS"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    PASSPORT = "PASSPORT"


class DocCategory(StrEnum):
    """Document category labels emitted by the context classifier."""

    KYC_IDENTITY = "KYC_IDENTITY"
    GST_INVOICE = "GST_INVOICE"
    RESUME_CV = "RESUME_CV"
    LEGAL_CONTRACT = "LEGAL_CONTRACT"
    FINANCIAL_STATEMENT = "FINANCIAL_STATEMENT"
    GENERAL_DOCUMENT = "GENERAL_DOCUMENT"


@dataclass(slots=True)
class RawDetectionMatch:
    """Ephemeral in-memory match used only inside the worker pipeline.

    NEVER serialize, log, or persist ``raw_value`` outside the ephemeral
    classification/masking pass.
    """

    entity_type: str
    detector_source: str
    char_start: int
    char_end: int
    confidence: float
    raw_value: str
    canonical_value: str
    has_checksum: bool = False
    priority_tier: int = 2
    page_number: int = 1
    requires_human_attention: bool = False
    metadata: dict[str, str | bool | float] = field(default_factory=dict)

    def __repr__(self) -> str:
        # Redact raw_value/canonical_value from repr to enforce zero-PII logs.
        return (
            f"RawDetectionMatch(entity_type={self.entity_type!r}, "
            f"detector_source={self.detector_source!r}, "
            f"span=({self.char_start}, {self.char_end}), "
            f"confidence={self.confidence:.3f}, has_checksum={self.has_checksum})"
        )


__all__ = [
    "BBoxNormalized",
    "DetectedEntityCandidate",
    "DocCategory",
    "EntityType",
    "NormalizedDocument",
    "RawDetectionMatch",
    "RecommendedAction",
    "RedactionAction",
    "SpanSource",
    "TextSpan",
]

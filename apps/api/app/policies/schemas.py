"""Schemas for immutable privacy policies and policy rules."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from app.policies.regex_validator import validate_safe_regex

PolicyAction = Literal[
    "BLOCK",
    "REQUIRE_APPROVAL",
    "REDACT",
    "MASK_LAST4",
    "PSEUDONYMIZE",
    "ALLOW",
]


class PolicyRuleSchema(BaseModel):
    """Single rule inside an immutable privacy policy version."""

    entity_type: str = Field(min_length=1, max_length=64)
    action: PolicyAction
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    doc_categories: list[str] = Field(default_factory=list)
    custom_regex: str | None = Field(default=None, max_length=256)
    mask_label: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _validate_invariants(self) -> PolicyRuleSchema:
        normalized_entity = self.entity_type.strip().upper()
        self.entity_type = normalized_entity
        if normalized_entity == "AADHAAR" and self.action == "PSEUDONYMIZE":
            raise ValueError("AADHAAR cannot use PSEUDONYMIZE action")
        if self.custom_regex is not None:
            validate_safe_regex(self.custom_regex)
        return self


class CreatePolicyRequest(BaseModel):
    """Request body for POST /policies."""

    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    compliance_profile: Literal["INDIA_DPDP", "BLIND_CV", "LEGAL_PRIVILEGE", "CUSTOM"] = (
        "INDIA_DPDP"
    )
    default_action: PolicyAction = "REDACT"
    rules: list[PolicyRuleSchema] = Field(default_factory=list, max_length=50)


class PolicyResponse(BaseModel):
    """Immutable policy version representation."""

    id: UUID
    organization_id: UUID
    name: str
    version: int = Field(ge=1)
    description: str
    compliance_profile: str
    default_action: PolicyAction
    rules: list[PolicyRuleSchema]
    is_system_preset: bool = False
    created_by: UUID | None = None
    created_at: datetime


class PolicyListResponse(BaseModel):
    """Cursor-paginated policy list response."""

    items: list[PolicyResponse]
    next_cursor: str | None = None

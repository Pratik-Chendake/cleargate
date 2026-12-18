"""Schemas for subscriptions, entitlements, and monthly usage meters."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

PlanCode = Literal["FREE_TRIAL", "PILOT_STARTER", "PRO_TEAM", "ENTERPRISE_IN"]


class PlanEntitlements(BaseModel):
    """Plan limits and feature flags."""

    plan_code: PlanCode
    display_name: str
    monthly_doc_limit: int = Field(ge=1)
    monthly_page_limit: int = Field(ge=1)
    max_file_size_mb: int = Field(ge=1, le=100)
    retention_hours_max: int = Field(ge=1)
    custom_policies_allowed: bool
    audit_export_allowed: bool
    price_inr_monthly: int = Field(ge=0)


class SubscriptionResponse(BaseModel):
    """Response for GET /billing/subscription."""

    organization_id: UUID
    plan_code: PlanCode
    status: Literal["ACTIVE", "TRIALING", "PAST_DUE", "CANCELED"]
    residency_region: str = "IN-BLR1"
    entitlements: PlanEntitlements
    current_period_start: datetime
    current_period_end: datetime


class UsageMeterResponse(BaseModel):
    """Response for GET /billing/usage."""

    organization_id: UUID
    period_yyyymm: str
    docs_processed: int = Field(ge=0)
    pages_processed: int = Field(ge=0)
    monthly_doc_limit: int = Field(ge=1)
    monthly_page_limit: int = Field(ge=1)
    docs_remaining: int = Field(ge=0)
    pages_remaining: int = Field(ge=0)
    updated_at: datetime

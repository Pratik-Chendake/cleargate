"""Atomic usage_meters QuotaService and subscription entitlement catalog."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from app.billing.schemas import (
    PlanCode,
    PlanEntitlements,
    SubscriptionResponse,
    UsageMeterResponse,
)
from app.core.errors import QuotaExceededError

PLAN_CATALOG: dict[PlanCode, PlanEntitlements] = {
    "FREE_TRIAL": PlanEntitlements(
        plan_code="FREE_TRIAL",
        display_name="Sandbox Trial",
        monthly_doc_limit=25,
        monthly_page_limit=250,
        max_file_size_mb=25,
        retention_hours_max=24,
        custom_policies_allowed=False,
        audit_export_allowed=False,
        price_inr_monthly=0,
    ),
    "PILOT_STARTER": PlanEntitlements(
        plan_code="PILOT_STARTER",
        display_name="Pilot Workspace",
        monthly_doc_limit=500,
        monthly_page_limit=5000,
        max_file_size_mb=50,
        retention_hours_max=72,
        custom_policies_allowed=True,
        audit_export_allowed=True,
        price_inr_monthly=2999,
    ),
    "PRO_TEAM": PlanEntitlements(
        plan_code="PRO_TEAM",
        display_name="Growth Team",
        monthly_doc_limit=2500,
        monthly_page_limit=25000,
        max_file_size_mb=50,
        retention_hours_max=168,
        custom_policies_allowed=True,
        audit_export_allowed=True,
        price_inr_monthly=9999,
    ),
    "ENTERPRISE_IN": PlanEntitlements(
        plan_code="ENTERPRISE_IN",
        display_name="India Enterprise",
        monthly_doc_limit=25000,
        monthly_page_limit=250000,
        max_file_size_mb=50,
        retention_hours_max=720,
        custom_policies_allowed=True,
        audit_export_allowed=True,
        price_inr_monthly=49999,
    ),
}

ATOMIC_USAGE_UPSERT_SQL = """
INSERT INTO usage_meters (
    id, organization_id, period_yyyymm, docs_processed, pages_processed, updated_at
)
VALUES (
    gen_random_uuid(), :org_id, :period_yyyymm, :doc_delta, :page_delta, NOW()
)
ON CONFLICT (organization_id, period_yyyymm) DO UPDATE
SET
    docs_processed = usage_meters.docs_processed + EXCLUDED.docs_processed,
    pages_processed = usage_meters.pages_processed + EXCLUDED.pages_processed,
    updated_at = NOW()
WHERE
    usage_meters.docs_processed + EXCLUDED.docs_processed <= :monthly_doc_limit
    AND usage_meters.pages_processed + EXCLUDED.pages_processed <= :monthly_page_limit
RETURNING docs_processed, pages_processed, updated_at;
""".strip()


class QuotaRepository(Protocol):
    """Persistence contract for tenant subscriptions & atomic usage_meters."""

    def get_subscription(self, organization_id: UUID) -> SubscriptionResponse: ...

    def set_plan(self, organization_id: UUID, plan_code: PlanCode) -> SubscriptionResponse: ...

    def get_usage(self, organization_id: UUID, period_yyyymm: str) -> UsageMeterResponse: ...

    def atomic_increment_usage(
        self,
        *,
        organization_id: UUID,
        period_yyyymm: str,
        doc_delta: int,
        page_delta: int,
        idempotency_key: str | None = None,
    ) -> UsageMeterResponse: ...


def current_period_yyyymm(now: datetime | None = None) -> str:
    dt = now or datetime.now(UTC)
    return dt.strftime("%Y%m")


class InMemoryQuotaRepository:
    """Thread-safe atomic in-memory quota & usage meter store."""

    def __init__(self, default_plan: PlanCode = "PILOT_STARTER") -> None:
        self._lock = threading.Lock()
        self._default_plan: PlanCode = default_plan
        self._plans: dict[UUID, PlanCode] = {}
        self._meters: dict[tuple[UUID, str], tuple[int, int, datetime]] = {}
        self._seen_keys: set[tuple[UUID, str, str]] = set()

    def get_subscription(self, organization_id: UUID) -> SubscriptionResponse:
        with self._lock:
            plan_code = self._plans.get(organization_id, self._default_plan)
        entitlements = PLAN_CATALOG[plan_code]
        now = datetime.now(UTC)
        period_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        period_end = (period_start + timedelta(days=32)).replace(day=1)
        return SubscriptionResponse(
            organization_id=organization_id,
            plan_code=plan_code,
            status="TRIALING" if plan_code == "FREE_TRIAL" else "ACTIVE",
            entitlements=entitlements,
            current_period_start=period_start,
            current_period_end=period_end,
        )

    def set_plan(self, organization_id: UUID, plan_code: PlanCode) -> SubscriptionResponse:
        with self._lock:
            self._plans[organization_id] = plan_code
        return self.get_subscription(organization_id)

    def get_usage(self, organization_id: UUID, period_yyyymm: str) -> UsageMeterResponse:
        sub = self.get_subscription(organization_id)
        with self._lock:
            docs, pages, updated_at = self._meters.get(
                (organization_id, period_yyyymm), (0, 0, datetime.now(UTC))
            )
        return UsageMeterResponse(
            organization_id=organization_id,
            period_yyyymm=period_yyyymm,
            docs_processed=docs,
            pages_processed=pages,
            monthly_doc_limit=sub.entitlements.monthly_doc_limit,
            monthly_page_limit=sub.entitlements.monthly_page_limit,
            docs_remaining=max(0, sub.entitlements.monthly_doc_limit - docs),
            pages_remaining=max(0, sub.entitlements.monthly_page_limit - pages),
            updated_at=updated_at,
        )

    def atomic_increment_usage(
        self,
        *,
        organization_id: UUID,
        period_yyyymm: str,
        doc_delta: int,
        page_delta: int,
        idempotency_key: str | None = None,
    ) -> UsageMeterResponse:
        if doc_delta < 0 or page_delta < 0:
            raise ValueError("Usage deltas must be non-negative")

        with self._lock:
            plan_code = self._plans.get(organization_id, self._default_plan)
            entitlements = PLAN_CATALOG[plan_code]
            if idempotency_key:
                dedup_key = (organization_id, period_yyyymm, idempotency_key)
                if dedup_key in self._seen_keys:
                    docs, pages, updated_at = self._meters.get(
                        (organization_id, period_yyyymm), (0, 0, datetime.now(UTC))
                    )
                    return UsageMeterResponse(
                        organization_id=organization_id,
                        period_yyyymm=period_yyyymm,
                        docs_processed=docs,
                        pages_processed=pages,
                        monthly_doc_limit=entitlements.monthly_doc_limit,
                        monthly_page_limit=entitlements.monthly_page_limit,
                        docs_remaining=max(0, entitlements.monthly_doc_limit - docs),
                        pages_remaining=max(0, entitlements.monthly_page_limit - pages),
                        updated_at=updated_at,
                    )

            docs, pages, _ = self._meters.get(
                (organization_id, period_yyyymm), (0, 0, datetime.now(UTC))
            )
            new_docs = docs + doc_delta
            new_pages = pages + page_delta
            if (
                new_docs > entitlements.monthly_doc_limit
                or new_pages > entitlements.monthly_page_limit
            ):
                raise QuotaExceededError(
                    "Monthly workspace quota exceeded",
                    code="QUOTA_EXCEEDED",
                    details={
                        "period_yyyymm": period_yyyymm,
                        "docs_processed": docs,
                        "monthly_doc_limit": entitlements.monthly_doc_limit,
                        "pages_processed": pages,
                        "monthly_page_limit": entitlements.monthly_page_limit,
                        "requested_docs": doc_delta,
                        "requested_pages": page_delta,
                    },
                )

            now = datetime.now(UTC)
            self._meters[(organization_id, period_yyyymm)] = (new_docs, new_pages, now)
            if idempotency_key:
                self._seen_keys.add((organization_id, period_yyyymm, idempotency_key))

            return UsageMeterResponse(
                organization_id=organization_id,
                period_yyyymm=period_yyyymm,
                docs_processed=new_docs,
                pages_processed=new_pages,
                monthly_doc_limit=entitlements.monthly_doc_limit,
                monthly_page_limit=entitlements.monthly_page_limit,
                docs_remaining=max(0, entitlements.monthly_doc_limit - new_docs),
                pages_remaining=max(0, entitlements.monthly_page_limit - new_pages),
                updated_at=now,
            )


class QuotaService:
    """Enforces subscription entitlements and atomic monthly usage_meters increments."""

    def __init__(self, repo: QuotaRepository) -> None:
        self._repo = repo

    def get_subscription(self, organization_id: UUID) -> SubscriptionResponse:
        return self._repo.get_subscription(organization_id)

    def get_usage(
        self, organization_id: UUID, period_yyyymm: str | None = None
    ) -> UsageMeterResponse:
        period = period_yyyymm or current_period_yyyymm()
        return self._repo.get_usage(organization_id, period)

    def check_can_ingest(
        self,
        *,
        organization_id: UUID,
        byte_size: int,
        doc_delta: int = 1,
        page_delta: int = 1,
    ) -> SubscriptionResponse:
        sub = self._repo.get_subscription(organization_id)
        max_bytes = sub.entitlements.max_file_size_mb * 1024 * 1024
        if byte_size > max_bytes:
            raise QuotaExceededError(
                f"File exceeds plan max size of {sub.entitlements.max_file_size_mb} MB",
                code="PLAN_FILE_SIZE_EXCEEDED",
                details={"max_file_size_mb": sub.entitlements.max_file_size_mb},
            )
        usage = self.get_usage(organization_id)
        if (
            usage.docs_processed + doc_delta > usage.monthly_doc_limit
            or usage.pages_processed + page_delta > usage.monthly_page_limit
        ):
            raise QuotaExceededError(
                "Monthly workspace quota exceeded",
                code="QUOTA_EXCEEDED",
                details={
                    "docs_remaining": usage.docs_remaining,
                    "pages_remaining": usage.pages_remaining,
                },
            )
        return sub

    def consume_usage(
        self,
        *,
        organization_id: UUID,
        doc_delta: int = 1,
        page_delta: int = 1,
        idempotency_key: str | None = None,
        period_yyyymm: str | None = None,
    ) -> UsageMeterResponse:
        period = period_yyyymm or current_period_yyyymm()
        return self._repo.atomic_increment_usage(
            organization_id=organization_id,
            period_yyyymm=period,
            doc_delta=doc_delta,
            page_delta=page_delta,
            idempotency_key=idempotency_key,
        )

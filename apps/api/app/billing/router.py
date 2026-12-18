"""FastAPI router for /billing endpoints matching contracts/openapi.yaml."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.billing.schemas import SubscriptionResponse, UsageMeterResponse
from app.core.dependencies import AppContainer, get_container, require_permission
from app.tenancy.context import TenantContext
from app.tenancy.rbac import Permission

router = APIRouter(prefix="/billing", tags=["billing"])

_BillingReadCtx = Annotated[TenantContext, Depends(require_permission(Permission.BILLING_READ))]
_ContainerDep = Annotated[AppContainer, Depends(get_container)]


@router.get(
    "/subscription",
    response_model=SubscriptionResponse,
    status_code=status.HTTP_200_OK,
    summary="Get current plan & entitlements",
)
def get_subscription(
    ctx: _BillingReadCtx,
    container: _ContainerDep,
) -> SubscriptionResponse:
    return container.quota.get_subscription(ctx.org_id)


@router.get(
    "/usage",
    response_model=UsageMeterResponse,
    status_code=status.HTTP_200_OK,
    summary="Get monthly doc/page usage meters",
)
def get_usage(
    ctx: _BillingReadCtx,
    container: _ContainerDep,
    period_yyyymm: Annotated[str | None, Query(pattern=r"^\d{6}$")] = None,
) -> UsageMeterResponse:
    return container.quota.get_usage(ctx.org_id, period_yyyymm=period_yyyymm)

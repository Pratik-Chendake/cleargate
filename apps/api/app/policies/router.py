"""FastAPI router for /policies endpoints matching contracts/openapi.yaml."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.core.dependencies import AppContainer, get_container, require_permission
from app.policies.schemas import CreatePolicyRequest, PolicyListResponse, PolicyResponse
from app.tenancy.context import TenantContext
from app.tenancy.rbac import Permission

router = APIRouter(prefix="/policies", tags=["policies"])

_ReadCtx = Annotated[TenantContext, Depends(require_permission(Permission.POLICIES_READ))]
_WriteCtx = Annotated[TenantContext, Depends(require_permission(Permission.POLICIES_WRITE))]
_ContainerDep = Annotated[AppContainer, Depends(get_container)]


@router.get(
    "",
    response_model=PolicyListResponse,
    status_code=status.HTTP_200_OK,
    summary="List privacy policies",
)
def list_policies(
    ctx: _ReadCtx,
    container: _ContainerDep,
    cursor: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> PolicyListResponse:
    items, next_cursor = container.policies.list_policies(
        organization_id=ctx.org_id,
        cursor=cursor,
        limit=limit,
    )
    return PolicyListResponse(items=items, next_cursor=next_cursor)


@router.post(
    "",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create new immutable policy version",
)
def create_policy(
    payload: CreatePolicyRequest,
    ctx: _WriteCtx,
    container: _ContainerDep,
) -> PolicyResponse:
    policy = container.policies.create_policy(
        organization_id=ctx.org_id,
        actor_user_id=ctx.user_id,
        req=payload,
    )
    container.audit.record_event(
        organization_id=ctx.org_id,
        event_type="POLICY_VERSION_CREATED",
        actor_user_id=ctx.user_id,
        resource_type="privacy_policy",
        resource_id=str(policy.id),
        request_id=ctx.request_id,
        metadata={
            "name": policy.name,
            "version": policy.version,
            "compliance_profile": policy.compliance_profile,
        },
    )
    return policy

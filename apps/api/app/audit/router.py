"""FastAPI router for /audit endpoints matching contracts/openapi.yaml."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Body, Depends, Query, status

from app.audit.schemas import (
    AuditEventListResponse,
    AuditExportRequest,
    AuditExportResponse,
)
from app.core.dependencies import AppContainer, get_container, require_permission
from app.tenancy.context import TenantContext
from app.tenancy.rbac import Permission

router = APIRouter(prefix="/audit", tags=["audit"])

_AuditReadCtx = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_READ))]
_AuditExportCtx = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_EXPORT))]
_ContainerDep = Annotated[AppContainer, Depends(get_container)]


@router.get(
    "/events",
    response_model=AuditEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="Query zero-PII hash-chained audit events (cursor paginated)",
)
def list_audit_events(
    ctx: _AuditReadCtx,
    container: _ContainerDep,
    cursor: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    event_type: Annotated[str | None, Query()] = None,
) -> AuditEventListResponse:
    items, next_cursor, chain_valid = container.audit.list_events_paginated(
        organization_id=ctx.org_id,
        cursor=cursor,
        limit=limit,
        event_type=event_type,
    )
    return AuditEventListResponse(
        items=items,
        next_cursor=next_cursor,
        chain_valid=chain_valid,
    )


@router.post(
    "/exports",
    response_model=AuditExportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Export DPDP compliance audit bundle",
)
def export_audit_bundle(
    ctx: _AuditExportCtx,
    container: _ContainerDep,
    payload: Annotated[AuditExportRequest | None, Body()] = None,
) -> AuditExportResponse:
    req = payload or AuditExportRequest()
    return container.audit.export_dpdp_bundle(
        organization_id=ctx.org_id,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
        start_at=req.start_at,
        end_at=req.end_at,
        include_chain_proof=req.include_chain_proof,
    )

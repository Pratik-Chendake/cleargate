"""FastAPI router for /documents endpoints matching contracts/openapi.yaml."""

from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Query, Response, status

from app.core.dependencies import (
    AppContainer,
    get_container,
    get_idempotency_key,
    require_permission,
)
from app.documents.schemas import (
    CreateManualBoxRequest,
    DocumentDetailResponse,
    DocumentListResponse,
    EntityItem,
    EntityListResponse,
    FinalizeDocumentRequest,
    FinalizeDocumentResponse,
    ManualBoxItem,
    OverrideEntityRequest,
    PreviewUrlResponse,
    SanitizationStatusResponse,
    SanitizeAcceptedResponse,
    SanitizeRequest,
    UploadInitRequest,
    UploadInitResponse,
)
from app.tenancy.context import TenantContext
from app.tenancy.rbac import Permission

router = APIRouter(prefix="/documents", tags=["documents"])

_DocCreateCtx = Annotated[TenantContext, Depends(require_permission(Permission.DOCUMENTS_CREATE))]
_DocReadCtx = Annotated[TenantContext, Depends(require_permission(Permission.DOCUMENTS_READ))]
_DocDeleteCtx = Annotated[TenantContext, Depends(require_permission(Permission.DOCUMENTS_DELETE))]
_DocSanitizeCtx = Annotated[
    TenantContext, Depends(require_permission(Permission.DOCUMENTS_SANITIZE))
]
_EntityReadCtx = Annotated[TenantContext, Depends(require_permission(Permission.ENTITIES_READ))]
_EntityOverrideCtx = Annotated[
    TenantContext, Depends(require_permission(Permission.ENTITIES_OVERRIDE))
]
_ManualBoxWriteCtx = Annotated[
    TenantContext, Depends(require_permission(Permission.MANUAL_BOXES_WRITE))
]
_IdempotencyKey = Annotated[str, Depends(get_idempotency_key)]
_ContainerDep = Annotated[AppContainer, Depends(get_container)]


@router.post(
    "/uploads",
    response_model=UploadInitResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Check quota and issue 5m single-PUT pre-signed upload URL",
)
def init_upload(
    payload: UploadInitRequest,
    idempotency_key: _IdempotencyKey,
    ctx: _DocCreateCtx,
    container: _ContainerDep,
) -> UploadInitResponse:
    return container.documents.init_upload(
        org_id=ctx.org_id,
        actor_user_id=ctx.user_id,
        idempotency_key=idempotency_key,
        request_id=ctx.request_id,
        req=payload,
    )


@router.post(
    "/{doc_id}/finalize",
    response_model=FinalizeDocumentResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Verify uploaded blob magic-bytes/SHA-256 and enqueue processing job",
)
def finalize_upload(
    doc_id: UUID,
    ctx: _DocCreateCtx,
    container: _ContainerDep,
    payload: Annotated[FinalizeDocumentRequest | None, Body()] = None,
) -> FinalizeDocumentResponse:
    page_count = payload.page_count if payload is not None else 1
    return container.documents.finalize_upload(
        org_id=ctx.org_id,
        doc_id=doc_id,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
        page_count=page_count,
    )


@router.get(
    "",
    response_model=DocumentListResponse,
    status_code=status.HTTP_200_OK,
    summary="List documents (keyset cursor pagination)",
)
def list_documents(
    ctx: _DocReadCtx,
    container: _ContainerDep,
    cursor: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
) -> DocumentListResponse:
    items, next_cursor = container.documents.list_documents(
        org_id=ctx.org_id,
        cursor=cursor,
        limit=limit,
        status_filter=status_filter,
    )
    return DocumentListResponse(items=items, next_cursor=next_cursor)


@router.get(
    "/{doc_id}",
    response_model=DocumentDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Get document metadata and versions",
)
def get_document(
    doc_id: UUID,
    ctx: _DocReadCtx,
    container: _ContainerDep,
) -> DocumentDetailResponse:
    return container.documents.get_document_detail(org_id=ctx.org_id, doc_id=doc_id)


@router.delete(
    "/{doc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Execute immediate physical + DB hard delete",
)
def delete_document(
    doc_id: UUID,
    ctx: _DocDeleteCtx,
    container: _ContainerDep,
) -> Response:
    container.documents.delete_document(
        org_id=ctx.org_id,
        doc_id=doc_id,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{doc_id}/preview-url",
    response_model=PreviewUrlResponse,
    status_code=status.HTTP_200_OK,
    summary="Issue 5m pre-signed GET URL for canvas rendering",
)
def get_preview_url(
    doc_id: UUID,
    ctx: _DocReadCtx,
    container: _ContainerDep,
    kind: Annotated[Literal["ORIGINAL", "SANITIZED"], Query()] = "ORIGINAL",
) -> PreviewUrlResponse:
    return container.documents.get_preview_url(
        org_id=ctx.org_id,
        doc_id=doc_id,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
        kind=kind,
    )


@router.get(
    "/{doc_id}/entities",
    response_model=EntityListResponse,
    status_code=status.HTTP_200_OK,
    summary="List detected entities (zero raw PII; masked preview + HMAC + normalized bbox)",
)
def list_entities(
    doc_id: UUID,
    ctx: _EntityReadCtx,
    container: _ContainerDep,
    cursor: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> EntityListResponse:
    return container.documents.list_entities(
        org_id=ctx.org_id,
        doc_id=doc_id,
        cursor=cursor,
        limit=limit,
    )


@router.patch(
    "/{doc_id}/entities/{entity_id}",
    response_model=EntityItem,
    status_code=status.HTTP_200_OK,
    summary="Override entity action (REDACT, MASK_LAST4, PSEUDONYMIZE, IGNORE)",
)
def override_entity(
    doc_id: UUID,
    entity_id: str,
    payload: OverrideEntityRequest,
    ctx: _EntityOverrideCtx,
    container: _ContainerDep,
) -> EntityItem:
    return container.documents.override_entity(
        org_id=ctx.org_id,
        doc_id=doc_id,
        entity_id=entity_id,
        action=payload.action,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
    )


@router.post(
    "/{doc_id}/manual-boxes",
    response_model=ManualBoxItem,
    status_code=status.HTTP_201_CREATED,
    summary="Add manual user-drawn redaction rectangle (normalized 0.0-1.0 coords)",
)
def add_manual_box(
    doc_id: UUID,
    payload: CreateManualBoxRequest,
    ctx: _ManualBoxWriteCtx,
    container: _ContainerDep,
) -> ManualBoxItem:
    return container.documents.add_manual_box(
        org_id=ctx.org_id,
        doc_id=doc_id,
        req=payload,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
    )


@router.delete(
    "/{doc_id}/manual-boxes/{box_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete manual box",
)
def delete_manual_box(
    doc_id: UUID,
    box_id: UUID,
    ctx: _ManualBoxWriteCtx,
    container: _ContainerDep,
) -> Response:
    container.documents.delete_manual_box(
        org_id=ctx.org_id,
        doc_id=doc_id,
        box_id=box_id,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{doc_id}/sanitize",
    response_model=SanitizeAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Enqueue forensic redaction + fail-closed post-export verification",
)
def enqueue_sanitize(
    doc_id: UUID,
    payload: SanitizeRequest,
    idempotency_key: _IdempotencyKey,
    ctx: _DocSanitizeCtx,
    container: _ContainerDep,
) -> SanitizeAcceptedResponse:
    return container.documents.enqueue_sanitize(
        org_id=ctx.org_id,
        doc_id=doc_id,
        req=payload,
        idempotency_key=idempotency_key,
        actor_user_id=ctx.user_id,
        request_id=ctx.request_id,
    )


@router.get(
    "/{doc_id}/sanitizations/{op_id}",
    response_model=SanitizationStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Poll sanitization job, verification status, download URL, and SHA-256 certificate",
)
def get_sanitization_status(
    doc_id: UUID,
    op_id: UUID,
    ctx: _DocReadCtx,
    container: _ContainerDep,
) -> SanitizationStatusResponse:
    return container.documents.get_sanitization_status(
        org_id=ctx.org_id,
        doc_id=doc_id,
        op_id=op_id,
    )

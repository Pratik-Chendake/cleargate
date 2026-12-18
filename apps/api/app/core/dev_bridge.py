"""Optional dev-only localhost spike bridge (strictly disabled in staging/production)."""

from __future__ import annotations

import base64
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from app.core.dependencies import AppContainer, get_container, get_request_id
from app.core.errors import ForbiddenError
from app.documents.schemas import EntityItem, VerificationReportSchema
from app.storage.service import InMemoryStorageBackend

_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


def _ensure_localhost_dev(
    request: Request,
    container: Annotated[AppContainer, Depends(get_container)],
) -> None:
    if (
        container.settings.environment not in {"local", "dev"}
        or not container.settings.enable_dev_spike_bridge
    ):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    client_host = request.client.host if request.client else ""
    if client_host not in _LOCAL_HOSTS:
        raise ForbiddenError(
            "Dev spike bridge is strictly restricted to localhost",
            code="DEV_BRIDGE_LOCALHOST_ONLY",
        )


class DevExtractionCallbackRequest(BaseModel):
    """Dev-only worker extraction result submission payload (zero raw PII)."""

    doc_category: str = "general"
    entities: list[EntityItem] = Field(default_factory=list)


class DevSanitizationCallbackRequest(BaseModel):
    """Dev-only worker sanitization completion payload."""

    output_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    pages_rasterized: list[int] = Field(default_factory=list)
    entity_counts: dict[str, int] = Field(default_factory=dict)
    verification: VerificationReportSchema
    output_bytes_b64: str | None = None


def create_dev_bridge_router() -> APIRouter:
    """Create localhost-only Phase 0 spike bridge router."""
    router = APIRouter(
        prefix="/dev-bridge",
        tags=["dev-bridge"],
        dependencies=[Depends(_ensure_localhost_dev)],
    )

    @router.put("/storage/{object_key:path}", status_code=status.HTTP_200_OK)
    async def dev_presigned_put(
        object_key: str,
        request: Request,
        exp: Annotated[int, Query()],
        sig: Annotated[str, Query()],
        container: Annotated[AppContainer, Depends(get_container)],
    ) -> dict[str, object]:
        backend = container.storage.backend
        if not isinstance(backend, InMemoryStorageBackend):
            raise ForbiddenError("Dev storage bridge requires memory storage backend")
        if not backend.verify_signature("PUT", object_key, exp, sig):
            raise ForbiddenError(
                "Invalid or expired pre-signed PUT signature", code="PRESIGN_EXPIRED"
            )
        body = await request.body()
        content_type = request.headers.get("Content-Type", "application/octet-stream")
        meta = backend.put_object_bytes(object_key, body, content_type=content_type)
        return {"object_key": meta.object_key, "byte_size": meta.byte_size, "etag": meta.etag}

    @router.get("/storage/{object_key:path}", status_code=status.HTTP_200_OK)
    async def dev_presigned_get(
        object_key: str,
        exp: Annotated[int, Query()],
        sig: Annotated[str, Query()],
        container: Annotated[AppContainer, Depends(get_container)],
        filename: Annotated[str | None, Query()] = None,
    ) -> Response:
        backend = container.storage.backend
        if not isinstance(backend, InMemoryStorageBackend):
            raise ForbiddenError("Dev storage bridge requires memory storage backend")
        if not backend.verify_signature("GET", object_key, exp, sig):
            raise ForbiddenError(
                "Invalid or expired pre-signed GET signature", code="PRESIGN_EXPIRED"
            )
        meta = backend.head_object(object_key)
        data = backend.get_object_bytes(object_key)
        headers: dict[str, str] = {}
        if filename:
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return Response(
            content=data,
            media_type=(
                meta.content_type if meta and meta.content_type else "application/octet-stream"
            ),
            headers=headers,
        )

    @router.post("/jobs/extraction/{org_id}/{doc_id}", status_code=status.HTTP_200_OK)
    async def dev_complete_extraction(
        org_id: str,
        doc_id: str,
        payload: DevExtractionCallbackRequest,
        request: Request,
        container: Annotated[AppContainer, Depends(get_container)],
    ) -> dict[str, object]:
        record = container.documents.record_extraction_results(
            org_id=UUID(org_id),
            doc_id=UUID(doc_id),
            doc_category=payload.doc_category,
            entities=payload.entities,
            request_id=get_request_id(request),
        )
        return {
            "doc_id": str(record.id),
            "status": record.status,
            "entity_count": len(record.entities),
        }

    @router.post("/jobs/sanitization/{org_id}/{doc_id}/{op_id}", status_code=status.HTTP_200_OK)
    async def dev_complete_sanitization(
        org_id: str,
        doc_id: str,
        op_id: str,
        payload: DevSanitizationCallbackRequest,
        request: Request,
        container: Annotated[AppContainer, Depends(get_container)],
    ) -> dict[str, object]:
        org_uuid = UUID(org_id)
        doc_uuid = UUID(doc_id)
        op_uuid = UUID(op_id)
        op = container.documents.repo.get_sanitization_op(org_uuid, doc_uuid, op_uuid)
        if op is not None and payload.output_bytes_b64 and payload.verification.passed:
            raw_bytes = base64.b64decode(payload.output_bytes_b64)
            container.storage.put_internal_bytes(
                org_id=org_uuid,
                object_key=op.output_object_key,
                data=raw_bytes,
                content_type="application/pdf",
            )
        updated = container.documents.record_sanitization_results(
            org_id=org_uuid,
            doc_id=doc_uuid,
            op_id=op_uuid,
            output_sha256=payload.output_sha256.lower(),
            pages_rasterized=payload.pages_rasterized,
            entity_counts=payload.entity_counts,
            verification=payload.verification,
            request_id=get_request_id(request),
        )
        return {
            "op_id": str(updated.op_id),
            "status": updated.status,
            "error_code": updated.error_code,
        }

    return router

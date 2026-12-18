"""Document ingestion, entity review, and sanitization orchestration service."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from uuid import UUID

from app.audit.service import AuditService
from app.billing.service import QuotaService
from app.core.config import Settings
from app.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationAppError,
)
from app.core.pagination import paginate_keyset
from app.documents.certificate import build_sanitization_certificate, render_certificate_pdf
from app.documents.jobs import (
    ExtractDetectJobPayload,
    JobDispatcher,
    SanitizeForensicJobPayload,
)
from app.documents.schemas import (
    CreateManualBoxRequest,
    DocumentDetailResponse,
    DocumentSummary,
    DocumentVersionSummary,
    EntityItem,
    EntityListResponse,
    FinalizeDocumentResponse,
    ManualBoxItem,
    OutputFormat,
    PreviewUrlResponse,
    RedactionDecisionSchema,
    SanitizationCertificate,
    SanitizationStatusResponse,
    SanitizeAcceptedResponse,
    SanitizeRequest,
    UploadInitRequest,
    UploadInitResponse,
    VerificationReportSchema,
)
from app.policies.engine import EntityPolicyInput, PolicyEngine
from app.policies.service import PolicyService
from app.storage.service import StorageService, sanitize_filename

_OUTPUT_MIME_MAP: dict[OutputFormat, str] = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "txt": "text/plain",
}


@dataclass(slots=True)
class DocumentRecord:
    """Internal document state (zero raw PII)."""

    id: UUID
    organization_id: UUID
    created_by: UUID
    filename: str
    mime_type: str
    doc_category: str
    status: str
    page_count: int
    byte_size: int
    created_at: datetime
    updated_at: datetime
    versions: list[DocumentVersionSummary] = field(default_factory=list)
    entities: dict[str, EntityItem] = field(default_factory=dict)
    manual_boxes: dict[UUID, ManualBoxItem] = field(default_factory=dict)


@dataclass(slots=True)
class SanitizationOpRecord:
    """Internal sanitization operation record."""

    op_id: UUID
    organization_id: UUID
    doc_id: UUID
    policy_id: str
    output_format: OutputFormat
    status: Literal["QUEUED", "RUNNING", "COMPLETED", "FAILED"]
    include_certificate: bool
    source_object_key: str
    output_object_key: str
    output_sha256: str | None = None
    certificate_object_key: str | None = None
    verification: VerificationReportSchema | None = None
    certificate: SanitizationCertificate | None = None
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None


class DocumentRepository(Protocol):
    """Persistence contract for documents, versions, entities, manual boxes, and ops."""

    def get_idempotency(
        self, organization_id: UUID, scope: str, idempotency_key: str
    ) -> tuple[str, Any] | None: ...

    def save_idempotency(
        self,
        organization_id: UUID,
        scope: str,
        idempotency_key: str,
        request_hash: str,
        response: Any,
    ) -> None: ...

    def create_document(self, record: DocumentRecord) -> None: ...

    def get_document(self, organization_id: UUID, doc_id: UUID) -> DocumentRecord | None: ...

    def list_documents(self, organization_id: UUID) -> list[DocumentRecord]: ...

    def delete_document(self, organization_id: UUID, doc_id: UUID) -> bool: ...

    def create_sanitization_op(self, op: SanitizationOpRecord) -> None: ...

    def get_sanitization_op(
        self, organization_id: UUID, doc_id: UUID, op_id: UUID
    ) -> SanitizationOpRecord | None: ...

    def list_sanitization_ops(
        self, organization_id: UUID, doc_id: UUID
    ) -> list[SanitizationOpRecord]: ...

    def is_approval_granted(
        self, organization_id: UUID, doc_id: UUID, approval_id: str
    ) -> bool: ...


class InMemoryDocumentRepository:
    """Thread-safe tenant-isolated in-memory document repository."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._docs: dict[tuple[UUID, UUID], DocumentRecord] = {}
        self._ops: dict[tuple[UUID, UUID, UUID], SanitizationOpRecord] = {}
        self._idempotency: dict[tuple[UUID, str, str], tuple[str, Any]] = {}
        self._approvals: set[tuple[UUID, UUID, str]] = set()

    def get_idempotency(
        self, organization_id: UUID, scope: str, idempotency_key: str
    ) -> tuple[str, Any] | None:
        with self._lock:
            return self._idempotency.get((organization_id, scope, idempotency_key))

    def save_idempotency(
        self,
        organization_id: UUID,
        scope: str,
        idempotency_key: str,
        request_hash: str,
        response: Any,
    ) -> None:
        with self._lock:
            self._idempotency[(organization_id, scope, idempotency_key)] = (
                request_hash,
                response,
            )

    def create_document(self, record: DocumentRecord) -> None:
        with self._lock:
            self._docs[(record.organization_id, record.id)] = record

    def get_document(self, organization_id: UUID, doc_id: UUID) -> DocumentRecord | None:
        with self._lock:
            return self._docs.get((organization_id, doc_id))

    def list_documents(self, organization_id: UUID) -> list[DocumentRecord]:
        with self._lock:
            return [doc for (org, _), doc in self._docs.items() if org == organization_id]

    def delete_document(self, organization_id: UUID, doc_id: UUID) -> bool:
        with self._lock:
            existed = self._docs.pop((organization_id, doc_id), None) is not None
            op_keys = [
                k for k in self._ops if k[0] == organization_id and k[1] == doc_id
            ]
            for k in op_keys:
                self._ops.pop(k, None)
            return existed

    def create_sanitization_op(self, op: SanitizationOpRecord) -> None:
        with self._lock:
            self._ops[(op.organization_id, op.doc_id, op.op_id)] = op

    def get_sanitization_op(
        self, organization_id: UUID, doc_id: UUID, op_id: UUID
    ) -> SanitizationOpRecord | None:
        with self._lock:
            return self._ops.get((organization_id, doc_id, op_id))

    def list_sanitization_ops(
        self, organization_id: UUID, doc_id: UUID
    ) -> list[SanitizationOpRecord]:
        with self._lock:
            return [
                op
                for (org, d_id, _), op in self._ops.items()
                if org == organization_id and d_id == doc_id
            ]

    def grant_approval_for_test(
        self, organization_id: UUID, doc_id: UUID, approval_id: str
    ) -> None:
        with self._lock:
            self._approvals.add((organization_id, doc_id, approval_id))

    def is_approval_granted(
        self, organization_id: UUID, doc_id: UUID, approval_id: str
    ) -> bool:
        with self._lock:
            return (organization_id, doc_id, approval_id) in self._approvals


def _fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class DocumentService:
    """Control-plane coordinator for upload, review, sanitization, and certificates."""

    def __init__(
        self,
        *,
        repo: DocumentRepository,
        storage: StorageService,
        quota: QuotaService,
        policies: PolicyService,
        policy_engine: PolicyEngine,
        audit: AuditService,
        dispatcher: JobDispatcher,
        settings: Settings,
    ) -> None:
        self._repo = repo
        self._storage = storage
        self._quota = quota
        self._policies = policies
        self._policy_engine = policy_engine
        self._audit = audit
        self._dispatcher = dispatcher
        self._settings = settings

    @property
    def repo(self) -> DocumentRepository:
        return self._repo

    def init_upload(
        self,
        *,
        org_id: UUID,
        actor_user_id: UUID,
        idempotency_key: str,
        request_id: str,
        req: UploadInitRequest,
    ) -> UploadInitResponse:
        scope = "POST:/documents/uploads"
        req_hash = _fingerprint(req.model_dump(mode="json"))
        cached = self._repo.get_idempotency(org_id, scope, idempotency_key)
        if cached is not None:
            prev_hash, prev_resp = cached
            if prev_hash != req_hash:
                raise ConflictError(
                    "Idempotency-Key already used with different request payload",
                    code="IDEMPOTENCY_CONFLICT",
                )
            return UploadInitResponse.model_validate(prev_resp)

        self._quota.check_can_ingest(
            organization_id=org_id,
            byte_size=req.byte_size,
            doc_delta=1,
            page_delta=req.page_count_estimate,
        )

        doc_id = uuid.uuid4()
        version_id = uuid.uuid4()
        safe_name = sanitize_filename(req.filename)
        object_key = self._storage.build_object_key(
            org_id=org_id,
            doc_id=doc_id,
            version_id=version_id,
            category="raw",
            filename=safe_name,
        )
        presigned = self._storage.create_presigned_upload(
            org_id=org_id,
            object_key=object_key,
            mime_type=req.mime_type,
            byte_size=req.byte_size,
            sha256_hex=req.sha256_hex.lower(),
        )

        now = datetime.now(UTC)
        version = DocumentVersionSummary(
            id=version_id,
            version_number=1,
            kind="ORIGINAL",
            mime_type=req.mime_type,
            byte_size=req.byte_size,
            sha256_hex=req.sha256_hex.lower(),
            page_count=req.page_count_estimate,
            storage_object_key=object_key,
            created_at=now,
        )
        record = DocumentRecord(
            id=doc_id,
            organization_id=org_id,
            created_by=actor_user_id,
            filename=safe_name,
            mime_type=req.mime_type,
            doc_category=req.doc_category,
            status="AWAITING_UPLOAD",
            page_count=req.page_count_estimate,
            byte_size=req.byte_size,
            created_at=now,
            updated_at=now,
            versions=[version],
        )
        self._repo.create_document(record)

        self._audit.record_event(
            organization_id=org_id,
            event_type="DOCUMENT_UPLOAD_INITIATED",
            actor_user_id=actor_user_id,
            resource_type="document",
            resource_id=str(doc_id),
            request_id=request_id,
            metadata={"mime_type": req.mime_type, "byte_size": req.byte_size},
        )

        response = UploadInitResponse(
            doc_id=doc_id,
            version_id=version_id,
            object_key=object_key,
            upload_url=presigned.url,
            method="PUT",
            headers=presigned.headers,
            expires_in_seconds=presigned.expires_in_seconds,
        )
        self._repo.save_idempotency(
            org_id, scope, idempotency_key, req_hash, response.model_dump(mode="json")
        )
        return response

    def finalize_upload(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        actor_user_id: UUID,
        request_id: str,
        page_count: int = 1,
    ) -> FinalizeDocumentResponse:
        doc = self._get_doc_or_raise(org_id, doc_id)
        original = self._get_latest_version(doc, kind="ORIGINAL")

        self._storage.verify_uploaded_object(
            org_id=org_id,
            object_key=original.storage_object_key,
            expected_mime_type=original.mime_type,
            expected_sha256_hex=original.sha256_hex,
        )

        effective_pages = max(1, min(page_count, self._settings.max_pages_per_doc))
        self._quota.consume_usage(
            organization_id=org_id,
            doc_delta=1,
            page_delta=effective_pages,
            idempotency_key=f"finalize:{doc_id}:{original.id}",
        )

        doc.page_count = effective_pages
        doc.status = "QUEUED_EXTRACTION"
        doc.updated_at = datetime.now(UTC)
        original.page_count = effective_pages

        job_id = str(uuid.uuid4())
        payload = ExtractDetectJobPayload(
            job_id=job_id,
            organization_id=org_id,
            doc_id=doc_id,
            version_id=original.id,
            object_key=original.storage_object_key,
            mime_type=original.mime_type,
            page_count=effective_pages,
            request_id=request_id,
        )
        self._dispatcher.enqueue_extract_and_detect(payload)

        self._audit.record_event(
            organization_id=org_id,
            event_type="DOCUMENT_FINALIZED",
            actor_user_id=actor_user_id,
            resource_type="document",
            resource_id=str(doc_id),
            request_id=request_id,
            metadata={"job_id": job_id, "page_count": effective_pages},
        )
        return FinalizeDocumentResponse(
            doc_id=doc_id,
            version_id=original.id,
            job_id=job_id,
            status=doc.status,
        )

    def list_documents(
        self,
        *,
        org_id: UUID,
        cursor: str | None,
        limit: int,
        status_filter: str | None = None,
    ) -> tuple[list[DocumentSummary], str | None]:
        docs = self._repo.list_documents(org_id)
        if status_filter:
            docs = [d for d in docs if d.status == status_filter]
        summaries = [self._to_summary(d) for d in docs]
        return paginate_keyset(
            summaries,
            cursor=cursor,
            limit=limit,
            key_fn=lambda s: (s.created_at, str(s.id)),
            descending=True,
        )

    def get_document_detail(self, *, org_id: UUID, doc_id: UUID) -> DocumentDetailResponse:
        doc = self._get_doc_or_raise(org_id, doc_id)
        return DocumentDetailResponse(
            document=self._to_summary(doc),
            versions=list(doc.versions),
            entity_count=len(doc.entities),
            manual_box_count=len(doc.manual_boxes),
        )

    def delete_document(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        actor_user_id: UUID,
        request_id: str,
    ) -> None:
        doc = self._get_doc_or_raise(org_id, doc_id)
        keys_to_purge = {v.storage_object_key for v in doc.versions}
        for op in self._repo.list_sanitization_ops(org_id, doc_id):
            keys_to_purge.add(op.output_object_key)
            if op.certificate_object_key:
                keys_to_purge.add(op.certificate_object_key)

        for key in keys_to_purge:
            self._storage.delete_object(org_id=org_id, object_key=key)

        self._repo.delete_document(org_id, doc_id)
        self._audit.record_event(
            organization_id=org_id,
            event_type="DOCUMENT_HARD_DELETED",
            actor_user_id=actor_user_id,
            resource_type="document",
            resource_id=str(doc_id),
            request_id=request_id,
            metadata={"purged_objects": len(keys_to_purge)},
        )

    def get_preview_url(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        actor_user_id: UUID,
        request_id: str,
        kind: Literal["ORIGINAL", "SANITIZED"] = "ORIGINAL",
    ) -> PreviewUrlResponse:
        doc = self._get_doc_or_raise(org_id, doc_id)
        version = self._get_latest_version(doc, kind=kind)
        presigned = self._storage.create_presigned_download(
            org_id=org_id,
            object_key=version.storage_object_key,
        )
        self._audit.record_event(
            organization_id=org_id,
            event_type="DOCUMENT_PREVIEW_URL_ISSUED",
            actor_user_id=actor_user_id,
            resource_type="document",
            resource_id=str(doc_id),
            request_id=request_id,
            metadata={"version_id": str(version.id), "kind": kind},
        )
        return PreviewUrlResponse(
            doc_id=doc_id,
            version_id=version.id,
            url=presigned.url,
            expires_in_seconds=presigned.expires_in_seconds,
        )

    def list_entities(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        cursor: str | None,
        limit: int,
    ) -> EntityListResponse:
        doc = self._get_doc_or_raise(org_id, doc_id)
        original = self._get_latest_version(doc, kind="ORIGINAL")
        entities = list(doc.entities.values())
        page_items, next_cursor = paginate_keyset(
            entities,
            cursor=cursor,
            limit=limit,
            key_fn=lambda e: (e.page_number, e.id),
            descending=False,
        )
        return EntityListResponse(
            document_id=str(doc_id),
            version_id=str(original.id),
            doc_category=doc.doc_category,
            items=page_items,
            next_cursor=next_cursor,
        )

    def override_entity(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        entity_id: str,
        action: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"],
        actor_user_id: UUID,
        request_id: str,
    ) -> EntityItem:
        doc = self._get_doc_or_raise(org_id, doc_id)
        entity = doc.entities.get(entity_id)
        if entity is None:
            raise NotFoundError("Detected entity not found", code="ENTITY_NOT_FOUND")
        if entity.entity_type.strip().upper() == "AADHAAR" and action == "PSEUDONYMIZE":
            raise ValidationAppError(
                "Aadhaar entities cannot be pseudonymized (must use MASK_LAST4, REDACT, or IGNORE)",
                code="AADHAAR_PSEUDONYMIZATION_FORBIDDEN",
            )
        updated = entity.model_copy(update={"user_action_override": action})
        doc.entities[entity_id] = updated
        doc.updated_at = datetime.now(UTC)

        self._audit.record_event(
            organization_id=org_id,
            event_type="ENTITY_ACTION_OVERRIDDEN",
            actor_user_id=actor_user_id,
            resource_type="detected_entity",
            resource_id=entity_id,
            request_id=request_id,
            metadata={
                "doc_id": str(doc_id),
                "entity_type": entity.entity_type,
                "action": action,
            },
        )
        return updated

    def add_manual_box(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        req: CreateManualBoxRequest,
        actor_user_id: UUID,
        request_id: str,
    ) -> ManualBoxItem:
        doc = self._get_doc_or_raise(org_id, doc_id)
        box = ManualBoxItem(
            id=uuid.uuid4(),
            document_id=doc_id,
            page_number=req.page_number,
            bbox=req.bbox,
            entity_type=req.entity_type.strip().upper(),
            action=req.action,
            label_text=req.label_text,
            created_by=actor_user_id,
            created_at=datetime.now(UTC),
        )
        doc.manual_boxes[box.id] = box
        doc.updated_at = datetime.now(UTC)

        self._audit.record_event(
            organization_id=org_id,
            event_type="MANUAL_BOX_CREATED",
            actor_user_id=actor_user_id,
            resource_type="manual_box",
            resource_id=str(box.id),
            request_id=request_id,
            metadata={"doc_id": str(doc_id), "page_number": box.page_number},
        )
        return box

    def delete_manual_box(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        box_id: UUID,
        actor_user_id: UUID,
        request_id: str,
    ) -> None:
        doc = self._get_doc_or_raise(org_id, doc_id)
        if box_id not in doc.manual_boxes:
            raise NotFoundError("Manual box not found", code="MANUAL_BOX_NOT_FOUND")
        del doc.manual_boxes[box_id]
        doc.updated_at = datetime.now(UTC)

        self._audit.record_event(
            organization_id=org_id,
            event_type="MANUAL_BOX_DELETED",
            actor_user_id=actor_user_id,
            resource_type="manual_box",
            resource_id=str(box_id),
            request_id=request_id,
            metadata={"doc_id": str(doc_id)},
        )

    def enqueue_sanitize(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        req: SanitizeRequest,
        idempotency_key: str,
        actor_user_id: UUID,
        request_id: str,
    ) -> SanitizeAcceptedResponse:
        scope = f"POST:/documents/{doc_id}/sanitize"
        req_hash = _fingerprint(req.model_dump(mode="json"))
        cached = self._repo.get_idempotency(org_id, scope, idempotency_key)
        if cached is not None:
            prev_hash, prev_resp = cached
            if prev_hash != req_hash:
                raise ConflictError(
                    "Idempotency-Key already used with different sanitization payload",
                    code="IDEMPOTENCY_CONFLICT",
                )
            return SanitizeAcceptedResponse.model_validate(prev_resp)

        doc = self._get_doc_or_raise(org_id, doc_id)
        original = self._get_latest_version(doc, kind="ORIGINAL")
        try:
            policy_uuid = UUID(req.policy_id)
        except ValueError as exc:
            raise ValidationAppError("policy_id must be a valid UUID", code="INVALID_POLICY_ID") from exc
        policy = self._policies.get_policy_or_raise(organization_id=org_id, policy_id=policy_uuid)

        policy_inputs = [
            EntityPolicyInput(
                entity_id=e.id,
                entity_type=e.entity_type,
                confidence=e.confidence,
                doc_category=doc.doc_category,
                user_action_override=e.user_action_override,
            )
            for e in doc.entities.values()
        ]
        evaluation = self._policy_engine.evaluate_document(
            policy=policy,
            entities=policy_inputs,
            aadhaar_mode=req.aadhaar_mode,
        )

        if evaluation.gate_decision == "BLOCK":
            self._audit.record_event(
                organization_id=org_id,
                event_type="SANITIZATION_BLOCKED_BY_POLICY",
                actor_user_id=actor_user_id,
                resource_type="document",
                resource_id=str(doc_id),
                request_id=request_id,
                metadata={"policy_id": str(policy.id), "winning_action": evaluation.winning_action},
            )
            raise ForbiddenError(
                "Sanitization blocked by workspace privacy policy",
                code="POLICY_BLOCKED",
                details={"policy_id": str(policy.id), "winning_action": evaluation.winning_action},
            )

        if evaluation.gate_decision == "REQUIRE_APPROVAL" and (
            not req.approval_id
            or not self._repo.is_approval_granted(org_id, doc_id, req.approval_id)
        ):
                self._audit.record_event(
                    organization_id=org_id,
                    event_type="SANITIZATION_APPROVAL_REQUIRED",
                    actor_user_id=actor_user_id,
                    resource_type="document",
                    resource_id=str(doc_id),
                    request_id=request_id,
                    metadata={"policy_id": str(policy.id)},
                )
                raise ConflictError(
                    "Four-eyes approval is required before sanitizing this document",
                    code="APPROVAL_REQUIRED",
                    details={"policy_id": str(policy.id)},
                )

        decisions: list[RedactionDecisionSchema] = []
        for entity in doc.entities.values():
            resolved = evaluation.resolutions[entity.id]
            masked_replacement: str | None = None
            if resolved.worker_action == "MASK_LAST4":
                masked_replacement = entity.masked_preview
            decisions.append(
                RedactionDecisionSchema(
                    entity_id=entity.id,
                    page_number=entity.page_number,
                    bbox=entity.bbox,
                    entity_type=entity.entity_type,
                    action=resolved.worker_action,
                    masked_replacement=masked_replacement,
                    label_text=(f"[{entity.entity_type}]" if req.burn_labels else None),
                    is_manual_box=False,
                )
            )
        for box in doc.manual_boxes.values():
            decisions.append(
                RedactionDecisionSchema(
                    entity_id=str(box.id),
                    page_number=box.page_number,
                    bbox=box.bbox,
                    entity_type=box.entity_type,
                    action=box.action,
                    masked_replacement=None,
                    label_text=(box.label_text or "[REDACTED]") if req.burn_labels else None,
                    is_manual_box=True,
                )
            )

        op_id = uuid.uuid4()
        job_id = str(uuid.uuid4())
        out_name = f"sanitized-{op_id}.{req.output_format}"
        output_key = self._storage.build_object_key(
            org_id=org_id,
            doc_id=doc_id,
            version_id=op_id,
            category="sanitized",
            filename=out_name,
        )

        op = SanitizationOpRecord(
            op_id=op_id,
            organization_id=org_id,
            doc_id=doc_id,
            policy_id=str(policy.id),
            output_format=req.output_format,
            status="QUEUED",
            include_certificate=req.include_certificate,
            source_object_key=original.storage_object_key,
            output_object_key=output_key,
        )
        self._repo.create_sanitization_op(op)
        doc.status = "QUEUED_SANITIZATION"
        doc.updated_at = datetime.now(UTC)

        payload = SanitizeForensicJobPayload(
            job_id=job_id,
            organization_id=org_id,
            doc_id=doc_id,
            op_id=op_id,
            source_object_key=original.storage_object_key,
            output_object_key=output_key,
            source_mime_type=original.mime_type,
            output_format=req.output_format,
            decisions=decisions,
            paranoid_rasterize_all_pages=req.paranoid_rasterize_all_pages,
            burn_labels=req.burn_labels,
            include_certificate=req.include_certificate,
            request_id=request_id,
        )
        self._dispatcher.enqueue_sanitize_forensic(payload)

        self._audit.record_event(
            organization_id=org_id,
            event_type="SANITIZATION_QUEUED",
            actor_user_id=actor_user_id,
            resource_type="sanitization_operation",
            resource_id=str(op_id),
            request_id=request_id,
            metadata={
                "doc_id": str(doc_id),
                "policy_id": str(policy.id),
                "output_format": req.output_format,
                "decision_count": len(decisions),
            },
        )

        response = SanitizeAcceptedResponse(
            op_id=op_id,
            doc_id=doc_id,
            job_id=job_id,
            status="QUEUED",
            policy_id=str(policy.id),
            decision_count=len(decisions),
        )
        self._repo.save_idempotency(
            org_id, scope, idempotency_key, req_hash, response.model_dump(mode="json")
        )
        return response

    def get_sanitization_status(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        op_id: UUID,
    ) -> SanitizationStatusResponse:
        self._get_doc_or_raise(org_id, doc_id)
        op = self._repo.get_sanitization_op(org_id, doc_id, op_id)
        if op is None:
            raise NotFoundError("Sanitization operation not found", code="OPERATION_NOT_FOUND")

        download_url: str | None = None
        cert_pdf_url: str | None = None
        expires_in: int | None = None
        if op.status == "COMPLETED" and op.verification and op.verification.passed:
            presigned = self._storage.create_presigned_download(
                org_id=org_id,
                object_key=op.output_object_key,
                download_filename=f"sanitized-{doc_id}.{op.output_format}",
            )
            download_url = presigned.url
            expires_in = presigned.expires_in_seconds
            if op.certificate_object_key:
                cert_presigned = self._storage.create_presigned_download(
                    org_id=org_id,
                    object_key=op.certificate_object_key,
                    download_filename=f"certificate-{op_id}.pdf",
                )
                cert_pdf_url = cert_presigned.url

        return SanitizationStatusResponse(
            op_id=op.op_id,
            doc_id=op.doc_id,
            status=op.status,
            output_format=op.output_format,
            output_sha256=op.output_sha256,
            download_url=download_url,
            expires_in_seconds=expires_in,
            verification=op.verification,
            certificate=op.certificate,
            certificate_pdf_url=cert_pdf_url,
            error_code=op.error_code,
            error_message=op.error_message,
            created_at=op.created_at,
            completed_at=op.completed_at,
        )

    def record_extraction_results(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        doc_category: str,
        entities: list[EntityItem],
        request_id: str,
    ) -> DocumentRecord:
        """Persist zero-PII worker extraction/detection entities onto document."""
        doc = self._get_doc_or_raise(org_id, doc_id)
        doc.doc_category = doc_category
        doc.entities = {e.id: e for e in entities}
        doc.status = "READY_FOR_REVIEW"
        doc.updated_at = datetime.now(UTC)

        self._audit.record_event(
            organization_id=org_id,
            event_type="DOCUMENT_EXTRACTION_COMPLETED",
            actor_user_id=None,
            resource_type="document",
            resource_id=str(doc_id),
            request_id=request_id,
            metadata={"entity_count": len(entities), "doc_category": doc_category},
        )
        return doc

    def record_sanitization_results(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        op_id: UUID,
        output_sha256: str,
        pages_rasterized: list[int],
        entity_counts: dict[str, int],
        verification: VerificationReportSchema,
        request_id: str,
    ) -> SanitizationOpRecord:
        """Finalize sanitization operation with fail-closed PostExportVerification gate."""
        doc = self._get_doc_or_raise(org_id, doc_id)
        original = self._get_latest_version(doc, kind="ORIGINAL")
        op = self._repo.get_sanitization_op(org_id, doc_id, op_id)
        if op is None:
            raise NotFoundError("Sanitization operation not found", code="OPERATION_NOT_FOUND")

        op.verification = verification
        op.completed_at = datetime.now(UTC)

        if not verification.passed:
            # Fail closed: purge any unverified output blob and withhold download URL
            self._storage.delete_object(org_id=org_id, object_key=op.output_object_key)
            op.status = "FAILED"
            op.output_sha256 = None
            op.certificate = None
            op.certificate_object_key = None
            op.error_code = "DOC_REDACTION_VERIFICATION_FAILED"
            op.error_message = "Post-export forensic verification failed"
            doc.status = "SANITIZATION_FAILED"
            doc.updated_at = datetime.now(UTC)
            self._audit.record_event(
                organization_id=org_id,
                event_type="SANITIZATION_VERIFICATION_FAILED",
                actor_user_id=None,
                resource_type="sanitization_operation",
                resource_id=str(op_id),
                request_id=request_id,
                metadata={
                    "doc_id": str(doc_id),
                    "residual_matches": verification.residual_matches,
                    "error_code": "DOC_REDACTION_VERIFICATION_FAILED",
                },
            )
            return op

        policy = self._policies.get_policy_or_raise(
            organization_id=org_id, policy_id=UUID(op.policy_id)
        )
        op.status = "COMPLETED"
        op.output_sha256 = output_sha256
        doc.status = "SANITIZED"
        doc.updated_at = datetime.now(UTC)

        sanitized_meta = self._storage.backend.head_object(op.output_object_key)
        doc.versions.append(
            DocumentVersionSummary(
                id=op.op_id,
                version_number=len(doc.versions) + 1,
                kind="SANITIZED",
                mime_type=_OUTPUT_MIME_MAP[op.output_format],
                byte_size=sanitized_meta.byte_size if sanitized_meta else 0,
                sha256_hex=output_sha256,
                page_count=doc.page_count,
                storage_object_key=op.output_object_key,
                created_at=datetime.now(UTC),
            )
        )

        if op.include_certificate:
            cert = build_sanitization_certificate(
                organization_id=org_id,
                document_id=doc_id,
                operation_id=op_id,
                policy_id=str(policy.id),
                policy_name=policy.name,
                policy_version=policy.version,
                compliance_profile=policy.compliance_profile,
                source_sha256=original.sha256_hex,
                output_sha256=output_sha256,
                output_format=op.output_format,
                pages_rasterized=pages_rasterized,
                entity_counts=entity_counts,
                manual_boxes_count=len(doc.manual_boxes),
                verification=verification,
                residency_region=f"IN-{self._settings.region.upper()}",
            )
            op.certificate = cert
            cert_pdf = render_certificate_pdf(cert)
            cert_key = self._storage.build_object_key(
                org_id=org_id,
                doc_id=doc_id,
                version_id=op_id,
                category="certificate",
                filename=f"certificate-{op_id}.pdf",
            )
            self._storage.put_internal_bytes(
                org_id=org_id,
                object_key=cert_key,
                data=cert_pdf,
                content_type="application/pdf",
            )
            op.certificate_object_key = cert_key

        self._audit.record_event(
            organization_id=org_id,
            event_type="SANITIZATION_COMPLETED",
            actor_user_id=None,
            resource_type="sanitization_operation",
            resource_id=str(op_id),
            request_id=request_id,
            metadata={"doc_id": str(doc_id), "output_sha256": output_sha256},
        )
        return op

    def _get_doc_or_raise(self, org_id: UUID, doc_id: UUID) -> DocumentRecord:
        doc = self._repo.get_document(org_id, doc_id)
        if doc is None:
            raise NotFoundError("Document not found", code="DOCUMENT_NOT_FOUND")
        return doc

    @staticmethod
    def _get_latest_version(
        doc: DocumentRecord, *, kind: Literal["ORIGINAL", "SANITIZED"]
    ) -> DocumentVersionSummary:
        matches = [v for v in doc.versions if v.kind == kind]
        if not matches:
            raise NotFoundError(f"{kind} document version not found", code="VERSION_NOT_FOUND")
        return matches[-1]

    @staticmethod
    def _to_summary(doc: DocumentRecord) -> DocumentSummary:
        return DocumentSummary(
            id=doc.id,
            organization_id=doc.organization_id,
            filename=doc.filename,
            mime_type=doc.mime_type,
            doc_category=doc.doc_category,
            status=doc.status,
            page_count=doc.page_count,
            byte_size=doc.byte_size,
            created_at=doc.created_at,
            updated_at=doc.updated_at,
        )

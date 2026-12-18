"""Tamper-evident hash-chained zero-PII AuditService."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID

from app.audit.schemas import (
    AuditEventItem,
    AuditExportResponse,
    ChainVerificationResult,
)
from app.core.logging import scrub_pii_value
from app.core.pagination import paginate_keyset
from app.storage.service import StorageService

GENESIS_HASH = "0" * 64


class AuditRepository(Protocol):
    """Persistence contract for append-only hash-chained audit events."""

    def append_event(
        self,
        *,
        organization_id: UUID,
        event_type: str,
        actor_user_id: UUID | None,
        resource_type: str,
        resource_id: str | None,
        request_id: str,
        metadata: dict[str, Any],
    ) -> AuditEventItem: ...

    def list_events(self, organization_id: UUID) -> list[AuditEventItem]: ...


def compute_event_hash(
    *,
    seq: int,
    organization_id: UUID,
    event_type: str,
    actor_user_id: UUID | None,
    resource_type: str,
    resource_id: str | None,
    request_id: str,
    metadata: dict[str, Any],
    created_at: datetime,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash linking this event to prev_hash."""
    canonical = {
        "seq": seq,
        "organization_id": str(organization_id),
        "event_type": event_type,
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "request_id": request_id,
        "metadata": metadata,
        "created_at": created_at.astimezone(UTC).isoformat(),
        "prev_hash": prev_hash,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


class InMemoryAuditRepository:
    """Thread-safe append-only in-memory hash chain store."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events_by_org: dict[UUID, list[AuditEventItem]] = {}

    def append_event(
        self,
        *,
        organization_id: UUID,
        event_type: str,
        actor_user_id: UUID | None,
        resource_type: str,
        resource_id: str | None,
        request_id: str,
        metadata: dict[str, Any],
    ) -> AuditEventItem:
        scrubbed = scrub_pii_value(metadata)
        safe_meta = scrubbed if isinstance(scrubbed, dict) else {}
        with self._lock:
            chain = self._events_by_org.setdefault(organization_id, [])
            seq = len(chain) + 1
            prev_hash = chain[-1].event_hash if chain else GENESIS_HASH
            created_at = datetime.now(UTC)
            event_hash = compute_event_hash(
                seq=seq,
                organization_id=organization_id,
                event_type=event_type,
                actor_user_id=actor_user_id,
                resource_type=resource_type,
                resource_id=resource_id,
                request_id=request_id,
                metadata=safe_meta,
                created_at=created_at,
                prev_hash=prev_hash,
            )
            item = AuditEventItem(
                id=uuid.uuid4(),
                organization_id=organization_id,
                seq=seq,
                event_type=event_type,
                actor_user_id=actor_user_id,
                resource_type=resource_type,
                resource_id=resource_id,
                request_id=request_id,
                metadata=safe_meta,
                prev_hash=prev_hash,
                event_hash=event_hash,
                created_at=created_at,
            )
            chain.append(item)
            return item

    def list_events(self, organization_id: UUID) -> list[AuditEventItem]:
        with self._lock:
            return list(self._events_by_org.get(organization_id, []))

    def _tamper_for_test(self, organization_id: UUID, index: int, **updates: Any) -> None:
        """Test-only helper to verify tamper detection."""
        with self._lock:
            chain = self._events_by_org[organization_id]
            chain[index] = chain[index].model_copy(update=updates)


class AuditService:
    """Zero-PII audit service with cryptographic hash-chain verification & DPDP exports."""

    def __init__(self, repo: AuditRepository, storage: StorageService) -> None:
        self._repo = repo
        self._storage = storage

    @property
    def repo(self) -> AuditRepository:
        return self._repo

    def record_event(
        self,
        *,
        organization_id: UUID,
        event_type: str,
        actor_user_id: UUID | None,
        resource_type: str,
        resource_id: str | None,
        request_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEventItem:
        """Append a zero-PII scrubbed event onto the organization's hash chain."""
        return self._repo.append_event(
            organization_id=organization_id,
            event_type=event_type,
            actor_user_id=actor_user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            metadata=metadata or {},
        )

    def verify_chain(self, organization_id: UUID) -> ChainVerificationResult:
        """Verify entire per-tenant audit hash chain from genesis."""
        events = sorted(self._repo.list_events(organization_id), key=lambda e: e.seq)
        if not events:
            return ChainVerificationResult(
                valid=True,
                checked_count=0,
                head_seq=0,
                head_hash=GENESIS_HASH,
                broken_at_seq=None,
            )

        expected_prev = GENESIS_HASH
        expected_seq = 1
        for event in events:
            if event.seq != expected_seq or event.prev_hash != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    head_seq=events[-1].seq,
                    head_hash=events[-1].event_hash,
                    broken_at_seq=event.seq,
                )
            recomputed = compute_event_hash(
                seq=event.seq,
                organization_id=event.organization_id,
                event_type=event.event_type,
                actor_user_id=event.actor_user_id,
                resource_type=event.resource_type,
                resource_id=event.resource_id,
                request_id=event.request_id,
                metadata=event.metadata,
                created_at=event.created_at,
                prev_hash=event.prev_hash,
            )
            if recomputed != event.event_hash:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    head_seq=events[-1].seq,
                    head_hash=events[-1].event_hash,
                    broken_at_seq=event.seq,
                )
            expected_prev = event.event_hash
            expected_seq += 1

        return ChainVerificationResult(
            valid=True,
            checked_count=len(events),
            head_seq=events[-1].seq,
            head_hash=events[-1].event_hash,
            broken_at_seq=None,
        )

    def list_events_paginated(
        self,
        *,
        organization_id: UUID,
        cursor: str | None,
        limit: int,
        event_type: str | None = None,
    ) -> tuple[list[AuditEventItem], str | None, bool]:
        events = self._repo.list_events(organization_id)
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        page, next_cursor = paginate_keyset(
            events,
            cursor=cursor,
            limit=limit,
            key_fn=lambda e: (e.seq, str(e.id)),
            descending=True,
        )
        chain_result = self.verify_chain(organization_id)
        return page, next_cursor, chain_result.valid

    def export_dpdp_bundle(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID,
        request_id: str,
        start_at: datetime | None = None,
        end_at: datetime | None = None,
        include_chain_proof: bool = True,
    ) -> AuditExportResponse:
        """Build, store, and sign a DPDP compliance audit bundle with 5m pre-signed GET URL."""
        events = sorted(self._repo.list_events(organization_id), key=lambda e: e.seq)
        if start_at is not None:
            events = [e for e in events if e.created_at >= start_at]
        if end_at is not None:
            events = [e for e in events if e.created_at <= end_at]

        chain_check = self.verify_chain(organization_id)
        export_id = uuid.uuid4()
        now = datetime.now(UTC)

        bundle_payload: dict[str, Any] = {
            "schema_version": "1.0",
            "compliance_framework": "INDIA_DPDP_ACT_2023_RULES_2025",
            "export_id": str(export_id),
            "organization_id": str(organization_id),
            "exported_at": now.isoformat(),
            "event_count": len(events),
            "events": [e.model_dump(mode="json") for e in events],
        }
        if include_chain_proof:
            bundle_payload["chain_verification"] = chain_check.model_dump(mode="json")

        bundle_bytes = json.dumps(
            bundle_payload, sort_keys=True, indent=2, ensure_ascii=True
        ).encode("utf-8")
        bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()

        object_key = self._storage.build_object_key(
            org_id=organization_id,
            doc_id=export_id,
            version_id=export_id,
            category="audit-export",
            filename=f"dpdp-audit-bundle-{export_id}.json",
        )
        self._storage.put_internal_bytes(
            org_id=organization_id,
            object_key=object_key,
            data=bundle_bytes,
            content_type="application/json",
        )
        presigned = self._storage.create_presigned_download(
            org_id=organization_id,
            object_key=object_key,
            download_filename=f"dpdp-audit-bundle-{export_id}.json",
        )

        self.record_event(
            organization_id=organization_id,
            event_type="AUDIT_BUNDLE_EXPORTED",
            actor_user_id=actor_user_id,
            resource_type="audit_export",
            resource_id=str(export_id),
            request_id=request_id,
            metadata={"event_count": len(events), "bundle_sha256": bundle_sha256},
        )

        return AuditExportResponse(
            export_id=export_id,
            organization_id=organization_id,
            event_count=len(events),
            chain_verification=chain_check,
            bundle_sha256=bundle_sha256,
            download_url=presigned.url,
            expires_in_seconds=presigned.expires_in_seconds,
            created_at=now,
        )

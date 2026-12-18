"""Procrastinate job enqueue contracts and in-memory test/dev dispatcher."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.config import Settings
from app.documents.schemas import OutputFormat, RedactionDecisionSchema

try:
    import procrastinate

    _HAS_PROCRASTINATE = True
except ImportError:  # pragma: no cover - optional when procrastinate isn't installed
    procrastinate = None  # type: ignore[assignment]
    _HAS_PROCRASTINATE = False

TASK_EXTRACT_DETECT = "worker.extract_and_detect"
TASK_SANITIZE_FORENSIC = "worker.sanitize_forensic"
TASK_PURGE_EXPIRED = "worker.purge_expired"


class ExtractDetectJobPayload(BaseModel):
    """Contract dispatched to zero-egress doc-worker for extraction + PII detection."""

    job_id: str
    organization_id: UUID
    doc_id: UUID
    version_id: UUID
    object_key: str
    mime_type: str
    page_count: int = Field(ge=1, le=100)
    request_id: str
    enqueued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SanitizeForensicJobPayload(BaseModel):
    """Contract dispatched to zero-egress doc-worker for forensic redaction + verification."""

    job_id: str
    organization_id: UUID
    doc_id: UUID
    op_id: UUID
    source_object_key: str
    output_object_key: str
    source_mime_type: str
    output_format: OutputFormat
    decisions: list[RedactionDecisionSchema]
    paranoid_rasterize_all_pages: bool = False
    burn_labels: bool = True
    include_certificate: bool = True
    request_id: str
    enqueued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PurgeExpiredJobPayload(BaseModel):
    """Contract dispatched for scheduled TTL blob & artifact purge."""

    job_id: str
    organization_id: UUID
    doc_id: UUID
    object_keys: list[str]
    reason: Literal["TTL_EXPIRED", "USER_HARD_DELETE"]
    enqueued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


@dataclass(slots=True)
class DispatchedJob:
    """Recorded job envelope."""

    job_id: str
    task_name: str
    queue: str
    payload: dict[str, Any]
    enqueued_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class JobDispatcher(Protocol):
    """Abstract async/sync worker job queue dispatcher."""

    def enqueue_extract_and_detect(self, payload: ExtractDetectJobPayload) -> str: ...

    def enqueue_sanitize_forensic(self, payload: SanitizeForensicJobPayload) -> str: ...

    def enqueue_purge_expired(self, payload: PurgeExpiredJobPayload) -> str: ...

    def ping(self) -> bool: ...


class InMemoryJobDispatcher:
    """Thread-safe in-memory job queue for unit tests and dev-bridge."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.jobs: list[DispatchedJob] = []

    def enqueue_extract_and_detect(self, payload: ExtractDetectJobPayload) -> str:
        with self._lock:
            self.jobs.append(
                DispatchedJob(
                    job_id=payload.job_id,
                    task_name=TASK_EXTRACT_DETECT,
                    queue="doc_worker",
                    payload=payload.model_dump(mode="json"),
                )
            )
        return payload.job_id

    def enqueue_sanitize_forensic(self, payload: SanitizeForensicJobPayload) -> str:
        with self._lock:
            self.jobs.append(
                DispatchedJob(
                    job_id=payload.job_id,
                    task_name=TASK_SANITIZE_FORENSIC,
                    queue="doc_worker",
                    payload=payload.model_dump(mode="json"),
                )
            )
        return payload.job_id

    def enqueue_purge_expired(self, payload: PurgeExpiredJobPayload) -> str:
        with self._lock:
            self.jobs.append(
                DispatchedJob(
                    job_id=payload.job_id,
                    task_name=TASK_PURGE_EXPIRED,
                    queue="lifecycle",
                    payload=payload.model_dump(mode="json"),
                )
            )
        return payload.job_id

    def list_jobs(self) -> list[DispatchedJob]:
        with self._lock:
            return list(self.jobs)

    def ping(self) -> bool:
        return True


class ProcrastinateJobDispatcher:
    """Postgres-backed Procrastinate job enqueue adapter."""

    def __init__(self, settings: Settings, app_instance: Any | None = None) -> None:
        if app_instance is None:
            if not _HAS_PROCRASTINATE or procrastinate is None:
                raise RuntimeError("procrastinate is required when job_dispatcher_backend='procrastinate'")
            connector = procrastinate.PsycopgConnector(conninfo=settings.database_url)
            app_instance = procrastinate.App(connector=connector)
        self._app = app_instance

    @property
    def procrastinate_app(self) -> Any:
        return self._app

    def _defer(self, *, task_name: str, queue: str, lock: str, payload: dict[str, Any]) -> str:
        job_id = str(payload.get("job_id") or uuid.uuid4())
        self._app.configure_task(name=task_name, queue=queue).defer(
            lock=lock,
            **payload,
        )
        return job_id

    def enqueue_extract_and_detect(self, payload: ExtractDetectJobPayload) -> str:
        return self._defer(
            task_name=TASK_EXTRACT_DETECT,
            queue="doc_worker",
            lock=f"doc:{payload.doc_id}",
            payload=payload.model_dump(mode="json"),
        )

    def enqueue_sanitize_forensic(self, payload: SanitizeForensicJobPayload) -> str:
        return self._defer(
            task_name=TASK_SANITIZE_FORENSIC,
            queue="doc_worker",
            lock=f"sanitize:{payload.op_id}",
            payload=payload.model_dump(mode="json"),
        )

    def enqueue_purge_expired(self, payload: PurgeExpiredJobPayload) -> str:
        return self._defer(
            task_name=TASK_PURGE_EXPIRED,
            queue="lifecycle",
            lock=f"purge:{payload.doc_id}",
            payload=payload.model_dump(mode="json"),
        )

    def ping(self) -> bool:
        return self._app is not None

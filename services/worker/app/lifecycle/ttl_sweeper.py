"""TTL sweeper job contract and runner for 24h artifact & tmpfs purge."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.lifecycle.tmpfs_cleanup import (
    DEFAULT_TMPFS_MAX_AGE_SECONDS,
    reap_stale_tmpfs_workspaces,
)

TTL_SWEEP_JOB_NAME = "lifecycle.ttl_sweep"
TTL_SWEEP_QUEUE = "lifecycle"
TTL_SWEEP_CRON = "*/15 * * * *"
DEFAULT_TTL_HOURS = 24
FAILED_ARTIFACT_TTL_HOURS = 1
DEFAULT_BATCH_LIMIT = 500

ArtifactKind = Literal["source", "sanitized", "preview", "certificate"]


class RetentionPolicyConfig(BaseModel):
    """Configurable tenant/default retention policy parameters."""

    model_config = ConfigDict(extra="forbid")

    default_ttl_hours: int = Field(default=DEFAULT_TTL_HOURS, ge=1, le=24 * 365)
    failed_job_ttl_hours: int = Field(default=FAILED_ARTIFACT_TTL_HOURS, ge=1, le=168)
    export_ttl_hours: int = Field(default=DEFAULT_TTL_HOURS, ge=1, le=24 * 365)
    tmpfs_max_age_seconds: int = Field(default=DEFAULT_TMPFS_MAX_AGE_SECONDS, ge=10, le=86_400)
    batch_limit: int = Field(default=DEFAULT_BATCH_LIMIT, ge=1, le=5_000)


class ExpiredArtifactRecord(BaseModel):
    """Expired artifact metadata emitted by the control-plane DB query."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str = Field(min_length=1)
    organization_id: str = Field(min_length=1)
    document_id: str = Field(min_length=1)
    version_id: str | None = None
    storage_object_key: str = Field(min_length=3)
    artifact_kind: ArtifactKind
    expires_at: datetime

    @field_validator("storage_object_key")
    @classmethod
    def _no_traversal(cls, value: str) -> str:
        if ".." in value.split("/"):
            raise ValueError("storage_object_key must not contain '..'")
        return value

    @model_validator(mode="after")
    def _validate_tenant_prefix(self) -> ExpiredArtifactRecord:
        expected_prefix = f"{self.organization_id}/"
        if not self.storage_object_key.startswith(expected_prefix):
            raise ValueError("storage_object_key must start with '<organization_id>/'")
        return self


class TTLSweepRequest(BaseModel):
    """Job payload contract for scheduled or on-demand TTL sweeps."""

    model_config = ConfigDict(extra="forbid")

    sweep_id: str = Field(min_length=1)
    triggered_at: datetime
    organization_id: str | None = None
    dry_run: bool = False
    batch_limit: int = Field(default=DEFAULT_BATCH_LIMIT, ge=1, le=5_000)
    tmpfs_max_age_seconds: int = Field(default=DEFAULT_TMPFS_MAX_AGE_SECONDS, ge=10, le=86_400)


class TTLSweepFailure(BaseModel):
    """Zero-PII per-artifact failure item recorded during a TTL sweep."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str
    organization_id: str
    error_code: str
    reason: str


class TTLSweepResult(BaseModel):
    """Zero-PII audit summary returned by the TTL sweeper job."""

    model_config = ConfigDict(extra="forbid")

    sweep_id: str
    started_at: datetime
    completed_at: datetime
    dry_run: bool
    expired_found: int = Field(ge=0)
    storage_objects_deleted: int = Field(ge=0)
    db_records_purged: int = Field(ge=0)
    tmpfs_dirs_purged: int = Field(ge=0)
    tmpfs_bytes_reclaimed: int = Field(ge=0)
    failures: list[TTLSweepFailure] = Field(default_factory=list)
    passed: bool


@runtime_checkable
class ExpiredArtifactStore(Protocol):
    """Control-plane store adapter for querying and finalizing expired artifacts."""

    def list_expired(
        self,
        now: datetime,
        *,
        limit: int,
        organization_id: str | None = None,
    ) -> Sequence[ExpiredArtifactRecord]: ...

    def mark_purged(self, artifact_ids: Sequence[str], *, purged_at: datetime) -> int: ...


@runtime_checkable
class ObjectStorageDeleter(Protocol):
    """Storage adapter for deleting tenant-prefixed objects in S3/MinIO/Spaces."""

    def delete_object(self, organization_id: str, storage_object_key: str) -> bool: ...


@runtime_checkable
class AuditSink(Protocol):
    """Zero-PII audit logger receiving TTL sweep completion events."""

    def record_ttl_purge(self, result: TTLSweepResult) -> None: ...


class TTLSweeper:
    """Executes fail-safe TTL purging across object storage, DB records, and tmpfs."""

    def __init__(
        self,
        *,
        store: ExpiredArtifactStore | None = None,
        storage_deleter: ObjectStorageDeleter | None = None,
        tmpfs_root: str | Path | None = None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self._store = store
        self._storage_deleter = storage_deleter
        self._tmpfs_root = Path(tmpfs_root) if tmpfs_root is not None else None
        self._audit_sink = audit_sink

    def run_sweep(self, request: TTLSweepRequest) -> TTLSweepResult:
        """Execute one bounded TTL sweep batch and optional stale tmpfs reap."""
        started_at = datetime.now(tz=UTC)
        failures: list[TTLSweepFailure] = []
        expired_found = 0
        storage_deleted = 0
        db_purged = 0
        tmpfs_dirs_purged = 0
        tmpfs_bytes_reclaimed = 0

        if self._store is not None:
            records = list(
                self._store.list_expired(
                    request.triggered_at,
                    limit=request.batch_limit,
                    organization_id=request.organization_id,
                )
            )
            expired_found = len(records)

            if not request.dry_run and records:
                purged_ids: list[str] = []
                for rec in records:
                    if not rec.storage_object_key.startswith(f"{rec.organization_id}/"):
                        failures.append(
                            TTLSweepFailure(
                                artifact_id=rec.artifact_id,
                                organization_id=rec.organization_id,
                                error_code="TENANT_PREFIX_MISMATCH",
                                reason="Storage object key does not match organization_id prefix",
                            )
                        )
                        continue

                    if self._storage_deleter is None:
                        failures.append(
                            TTLSweepFailure(
                                artifact_id=rec.artifact_id,
                                organization_id=rec.organization_id,
                                error_code="STORAGE_DELETER_UNCONFIGURED",
                                reason="ObjectStorageDeleter is required to purge expired objects",
                            )
                        )
                        continue

                    try:
                        deleted = self._storage_deleter.delete_object(
                            rec.organization_id,
                            rec.storage_object_key,
                        )
                    except Exception as exc:  # noqa: BLE001 - isolate per-artifact deleter errors
                        failures.append(
                            TTLSweepFailure(
                                artifact_id=rec.artifact_id,
                                organization_id=rec.organization_id,
                                error_code="STORAGE_DELETE_EXCEPTION",
                                reason=type(exc).__name__,
                            )
                        )
                        continue

                    if deleted:
                        storage_deleted += 1
                        purged_ids.append(rec.artifact_id)
                    else:
                        failures.append(
                            TTLSweepFailure(
                                artifact_id=rec.artifact_id,
                                organization_id=rec.organization_id,
                                error_code="STORAGE_DELETE_REJECTED",
                                reason="Object storage deleter returned False",
                            )
                        )

                if purged_ids:
                    db_purged = self._store.mark_purged(
                        purged_ids,
                        purged_at=datetime.now(tz=UTC),
                    )

        if not request.dry_run and self._tmpfs_root is not None:
            tmpfs_report = reap_stale_tmpfs_workspaces(
                self._tmpfs_root,
                max_age_seconds=request.tmpfs_max_age_seconds,
                now_epoch=request.triggered_at.timestamp(),
            )
            tmpfs_dirs_purged = tmpfs_report.dirs_removed
            tmpfs_bytes_reclaimed = tmpfs_report.bytes_zeroed
            for err in tmpfs_report.errors:
                failures.append(
                    TTLSweepFailure(
                        artifact_id="tmpfs",
                        organization_id=request.organization_id or "system",
                        error_code="TMPFS_REAP_ERROR",
                        reason=err,
                    )
                )

        completed_at = datetime.now(tz=UTC)
        result = TTLSweepResult(
            sweep_id=request.sweep_id,
            started_at=started_at,
            completed_at=completed_at,
            dry_run=request.dry_run,
            expired_found=expired_found,
            storage_objects_deleted=storage_deleted,
            db_records_purged=db_purged,
            tmpfs_dirs_purged=tmpfs_dirs_purged,
            tmpfs_bytes_reclaimed=tmpfs_bytes_reclaimed,
            failures=failures,
            passed=len(failures) == 0,
        )

        if self._audit_sink is not None:
            self._audit_sink.record_ttl_purge(result)

        return result


def build_ttl_sweep_job_spec() -> dict[str, Any]:
    """Return the canonical Procrastinate / scheduler job registration contract."""
    return {
        "name": TTL_SWEEP_JOB_NAME,
        "queue": TTL_SWEEP_QUEUE,
        "cron": TTL_SWEEP_CRON,
        "lock": TTL_SWEEP_JOB_NAME,
        "request_schema": TTLSweepRequest.model_json_schema(),
        "result_schema": TTLSweepResult.model_json_schema(),
    }

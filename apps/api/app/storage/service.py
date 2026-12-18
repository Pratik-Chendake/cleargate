"""S3/MinIO/Spaces blr1 StorageService with strict /{org_id}/... prefix isolation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import posixpath
import re
import threading
import time
import urllib.parse
import zipfile
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from uuid import UUID

from app.core.config import Settings
from app.core.errors import (
    ForbiddenError,
    NotFoundError,
    PayloadTooLargeAppError,
    UnsupportedMediaTypeAppError,
    ValidationAppError,
)

try:
    import boto3
    from botocore.config import Config as BotoConfig

    _HAS_BOTO3 = True
except ImportError:  # pragma: no cover - optional when running isolated unit tests
    boto3 = None  # type: ignore[assignment]
    BotoConfig = None  # type: ignore[assignment]
    _HAS_BOTO3 = False

MAX_PRESIGN_TTL_SECONDS = 300
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

ALLOWED_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "text/plain",
        "text/csv",
        "image/png",
        "image/jpeg",
    }
)


@dataclass(frozen=True, slots=True)
class PresignedUpload:
    """Single-PUT pre-signed upload contract."""

    object_key: str
    url: str
    method: Literal["PUT"]
    headers: dict[str, str]
    expires_in_seconds: int


@dataclass(frozen=True, slots=True)
class PresignedDownload:
    """Pre-signed GET download/preview contract."""

    object_key: str
    url: str
    method: Literal["GET"]
    expires_in_seconds: int


@dataclass(frozen=True, slots=True)
class ObjectMetadata:
    """Metadata returned by object storage HEAD."""

    object_key: str
    byte_size: int
    content_type: str | None = None
    etag: str | None = None


class ObjectStorageBackend(Protocol):
    """Abstract object storage backend."""

    def generate_presigned_put_url(
        self,
        *,
        object_key: str,
        content_type: str,
        content_length: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> PresignedUpload: ...

    def generate_presigned_get_url(
        self,
        *,
        object_key: str,
        expires_in_seconds: int,
        download_filename: str | None = None,
    ) -> PresignedDownload: ...

    def head_object(self, object_key: str) -> ObjectMetadata | None: ...

    def get_object_bytes(self, object_key: str) -> bytes: ...

    def put_object_bytes(
        self, object_key: str, data: bytes, *, content_type: str
    ) -> ObjectMetadata: ...

    def delete_object(self, object_key: str) -> bool: ...

    def ping(self) -> bool: ...


class S3StorageBackend:
    """Boto3 S3-compatible backend (AWS Mumbai ap-south-1, DO Spaces blr1, MinIO)."""

    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        if client is None:
            if not _HAS_BOTO3 or boto3 is None or BotoConfig is None:
                raise RuntimeError("boto3 is required when storage_backend='s3'")
            addressing_style = "path" if settings.s3_force_path_style else "virtual"
            client = boto3.client(
                "s3",
                endpoint_url=settings.s3_endpoint_url,
                region_name=settings.s3_region,
                aws_access_key_id=settings.s3_access_key_id,
                aws_secret_access_key=settings.s3_secret_access_key,
                config=BotoConfig(
                    signature_version="s3v4",
                    s3={"addressing_style": addressing_style},
                ),
            )
        self._client = client
        self._bucket = settings.s3_bucket

    def generate_presigned_put_url(
        self,
        *,
        object_key: str,
        content_type: str,
        content_length: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> PresignedUpload:
        sha256_b64 = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        params: dict[str, Any] = {
            "Bucket": self._bucket,
            "Key": object_key,
            "ContentType": content_type,
            "ContentLength": content_length,
            "ChecksumSHA256": sha256_b64,
        }
        url = self._client.generate_presigned_url(
            ClientMethod="put_object",
            Params=params,
            ExpiresIn=expires_in_seconds,
            HttpMethod="PUT",
        )
        return PresignedUpload(
            object_key=object_key,
            url=url,
            method="PUT",
            headers={
                "Content-Type": content_type,
                "x-amz-checksum-sha256": sha256_b64,
            },
            expires_in_seconds=expires_in_seconds,
        )

    def generate_presigned_get_url(
        self,
        *,
        object_key: str,
        expires_in_seconds: int,
        download_filename: str | None = None,
    ) -> PresignedDownload:
        params: dict[str, Any] = {"Bucket": self._bucket, "Key": object_key}
        if download_filename:
            safe_name = sanitize_filename(download_filename)
            params["ResponseContentDisposition"] = f'attachment; filename="{safe_name}"'
        url = self._client.generate_presigned_url(
            ClientMethod="get_object",
            Params=params,
            ExpiresIn=expires_in_seconds,
            HttpMethod="GET",
        )
        return PresignedDownload(
            object_key=object_key,
            url=url,
            method="GET",
            expires_in_seconds=expires_in_seconds,
        )

    def head_object(self, object_key: str) -> ObjectMetadata | None:
        try:
            resp = self._client.head_object(Bucket=self._bucket, Key=object_key)
        except Exception as exc:
            response_meta = getattr(exc, "response", {}) or {}
            status_code = response_meta.get("ResponseMetadata", {}).get("HTTPStatusCode")
            err_code = response_meta.get("Error", {}).get("Code")
            if status_code == 404 or err_code in {"404", "NoSuchKey", "NotFound"}:
                return None
            raise
        return ObjectMetadata(
            object_key=object_key,
            byte_size=int(resp.get("ContentLength", 0)),
            content_type=resp.get("ContentType"),
            etag=resp.get("ETag"),
        )

    def get_object_bytes(self, object_key: str) -> bytes:
        resp = self._client.get_object(Bucket=self._bucket, Key=object_key)
        body = resp["Body"]
        return body.read()

    def put_object_bytes(
        self, object_key: str, data: bytes, *, content_type: str
    ) -> ObjectMetadata:
        resp = self._client.put_object(
            Bucket=self._bucket,
            Key=object_key,
            Body=data,
            ContentType=content_type,
        )
        return ObjectMetadata(
            object_key=object_key,
            byte_size=len(data),
            content_type=content_type,
            etag=resp.get("ETag"),
        )

    def delete_object(self, object_key: str) -> bool:
        self._client.delete_object(Bucket=self._bucket, Key=object_key)
        return True

    def ping(self) -> bool:
        self._client.head_bucket(Bucket=self._bucket)
        return True


class InMemoryStorageBackend:
    """In-memory signed storage backend for unit tests & localhost dev-bridge."""

    def __init__(
        self,
        *,
        signing_secret: str = "dev-only-storage-presign-secret-32bytes",
        base_url: str = "/api/v1/dev-bridge/storage",
    ) -> None:
        self._lock = threading.Lock()
        self._objects: dict[str, tuple[bytes, str]] = {}
        self._signing_secret = signing_secret.encode("utf-8")
        self._base_url = base_url.rstrip("/")

    def sign(self, method: str, object_key: str, exp: int) -> str:
        msg = f"{method.upper()}:{object_key}:{exp}".encode()
        return hmac.new(self._signing_secret, msg, hashlib.sha256).hexdigest()

    def verify_signature(self, method: str, object_key: str, exp: int, sig: str) -> bool:
        if exp < int(time.time()):
            return False
        expected = self.sign(method, object_key, exp)
        return hmac.compare_digest(expected, sig)

    def generate_presigned_put_url(
        self,
        *,
        object_key: str,
        content_type: str,
        content_length: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> PresignedUpload:
        exp = int(time.time()) + expires_in_seconds
        sig = self.sign("PUT", object_key, exp)
        encoded_key = urllib.parse.quote(object_key, safe="/")
        url = f"{self._base_url}/{encoded_key}?exp={exp}&sig={sig}"
        sha256_b64 = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        return PresignedUpload(
            object_key=object_key,
            url=url,
            method="PUT",
            headers={
                "Content-Type": content_type,
                "x-amz-checksum-sha256": sha256_b64,
            },
            expires_in_seconds=expires_in_seconds,
        )

    def generate_presigned_get_url(
        self,
        *,
        object_key: str,
        expires_in_seconds: int,
        download_filename: str | None = None,
    ) -> PresignedDownload:
        exp = int(time.time()) + expires_in_seconds
        sig = self.sign("GET", object_key, exp)
        encoded_key = urllib.parse.quote(object_key, safe="/")
        query = f"exp={exp}&sig={sig}"
        if download_filename:
            query += f"&filename={urllib.parse.quote(sanitize_filename(download_filename))}"
        return PresignedDownload(
            object_key=object_key,
            url=f"{self._base_url}/{encoded_key}?{query}",
            method="GET",
            expires_in_seconds=expires_in_seconds,
        )

    def head_object(self, object_key: str) -> ObjectMetadata | None:
        with self._lock:
            item = self._objects.get(object_key)
        if item is None:
            return None
        data, content_type = item
        return ObjectMetadata(
            object_key=object_key,
            byte_size=len(data),
            content_type=content_type,
            etag=hashlib.sha256(data).hexdigest(),
        )

    def get_object_bytes(self, object_key: str) -> bytes:
        with self._lock:
            item = self._objects.get(object_key)
        if item is None:
            raise NotFoundError("Stored object not found", code="OBJECT_NOT_FOUND")
        return item[0]

    def put_object_bytes(
        self, object_key: str, data: bytes, *, content_type: str
    ) -> ObjectMetadata:
        with self._lock:
            self._objects[object_key] = (data, content_type)
        return ObjectMetadata(
            object_key=object_key,
            byte_size=len(data),
            content_type=content_type,
            etag=hashlib.sha256(data).hexdigest(),
        )

    def delete_object(self, object_key: str) -> bool:
        with self._lock:
            return self._objects.pop(object_key, None) is not None

    def ping(self) -> bool:
        return True


def sanitize_filename(filename: str) -> str:
    """Strip directory parts and unsafe characters from user-supplied filenames."""
    base = filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return "document.bin"
    return cleaned[:120]


class StorageService:
    """Tenant-isolated object storage facade enforcing /{org_id}/... prefix boundaries."""

    def __init__(self, backend: ObjectStorageBackend, settings: Settings) -> None:
        self._backend = backend
        self._settings = settings

    @property
    def backend(self) -> ObjectStorageBackend:
        return self._backend

    def build_object_key(
        self,
        *,
        org_id: UUID,
        doc_id: UUID,
        version_id: UUID,
        category: Literal["raw", "sanitized", "certificate", "audit-export"],
        filename: str,
    ) -> str:
        """Build canonical tenant-scoped object key: {org_id}/{doc_id}/{version_id}/{category}/{file}."""
        safe_file = sanitize_filename(filename)
        key = f"{org_id}/{doc_id}/{version_id}/{category}/{safe_file}"
        return self.validate_org_prefix(org_id, key)

    def validate_org_prefix(self, org_id: UUID, object_key: str) -> str:
        """Enforce strict /{org_id}/... prefix isolation and reject path traversal."""
        if not object_key or "\x00" in object_key or "\\" in object_key:
            raise ForbiddenError("Invalid object storage key", code="STORAGE_PREFIX_VIOLATION")
        decoded = urllib.parse.unquote(object_key)
        if ".." in decoded.split("/") or ".." in object_key:
            raise ForbiddenError(
                "Path traversal detected in storage key", code="STORAGE_PREFIX_VIOLATION"
            )
        normalized = posixpath.normpath(decoded).lstrip("/")
        expected_prefix = f"{org_id}/"
        if not normalized.startswith(expected_prefix):
            raise ForbiddenError(
                "Object key does not belong to active tenant prefix",
                code="STORAGE_PREFIX_VIOLATION",
            )
        return normalized

    def create_presigned_upload(
        self,
        *,
        org_id: UUID,
        object_key: str,
        mime_type: str,
        byte_size: int,
        sha256_hex: str,
    ) -> PresignedUpload:
        """Validate upload constraints and issue a <=5m single-PUT pre-signed URL."""
        validated_key = self.validate_org_prefix(org_id, object_key)
        if mime_type not in ALLOWED_MIME_TYPES:
            raise UnsupportedMediaTypeAppError(
                f"Unsupported MIME type: {mime_type}",
                code="UNSUPPORTED_MEDIA_TYPE",
            )
        if byte_size <= 0 or byte_size > self._settings.max_upload_bytes:
            raise PayloadTooLargeAppError(
                f"File size must be between 1 and {self._settings.max_upload_bytes} bytes",
                code="PAYLOAD_TOO_LARGE",
            )
        if not re.fullmatch(r"[0-9a-f]{64}", sha256_hex.lower()):
            raise ValidationAppError("sha256_hex must be 64 lowercase hex chars", code="INVALID_SHA256")

        ttl = min(self._settings.s3_presign_ttl_seconds, MAX_PRESIGN_TTL_SECONDS)
        return self._backend.generate_presigned_put_url(
            object_key=validated_key,
            content_type=mime_type,
            content_length=byte_size,
            sha256_hex=sha256_hex.lower(),
            expires_in_seconds=ttl,
        )

    def create_presigned_download(
        self,
        *,
        org_id: UUID,
        object_key: str,
        download_filename: str | None = None,
    ) -> PresignedDownload:
        """Validate tenant prefix and issue a <=5m pre-signed GET URL."""
        validated_key = self.validate_org_prefix(org_id, object_key)
        ttl = min(self._settings.s3_presign_ttl_seconds, MAX_PRESIGN_TTL_SECONDS)
        return self._backend.generate_presigned_get_url(
            object_key=validated_key,
            expires_in_seconds=ttl,
            download_filename=download_filename,
        )

    def verify_uploaded_object(
        self,
        *,
        org_id: UUID,
        object_key: str,
        expected_mime_type: str,
        expected_sha256_hex: str,
    ) -> ObjectMetadata:
        """Verify blob exists, size <= max, SHA-256 matches, and magic bytes match MIME."""
        validated_key = self.validate_org_prefix(org_id, object_key)
        meta = self._backend.head_object(validated_key)
        if meta is None:
            raise NotFoundError("Uploaded object missing from storage", code="UPLOAD_NOT_FOUND")
        if meta.byte_size <= 0 or meta.byte_size > self._settings.max_upload_bytes:
            raise PayloadTooLargeAppError(
                "Uploaded object exceeds allowed size limit", code="PAYLOAD_TOO_LARGE"
            )

        data = self._backend.get_object_bytes(validated_key)
        actual_sha256 = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256_hex.lower()):
            raise ValidationAppError(
                "Uploaded object SHA-256 checksum mismatch", code="CHECKSUM_MISMATCH"
            )

        if not verify_magic_bytes(data, expected_mime_type):
            raise UnsupportedMediaTypeAppError(
                "Uploaded file magic bytes do not match declared MIME type",
                code="INVALID_FILE_SIGNATURE",
            )
        return ObjectMetadata(
            object_key=validated_key,
            byte_size=len(data),
            content_type=expected_mime_type,
            etag=meta.etag or actual_sha256,
        )

    def put_internal_bytes(
        self, *, org_id: UUID, object_key: str, data: bytes, content_type: str
    ) -> ObjectMetadata:
        validated_key = self.validate_org_prefix(org_id, object_key)
        return self._backend.put_object_bytes(validated_key, data, content_type=content_type)

    def get_internal_bytes(self, *, org_id: UUID, object_key: str) -> bytes:
        validated_key = self.validate_org_prefix(org_id, object_key)
        return self._backend.get_object_bytes(validated_key)

    def delete_object(self, *, org_id: UUID, object_key: str) -> bool:
        validated_key = self.validate_org_prefix(org_id, object_key)
        return self._backend.delete_object(validated_key)

    def ping(self) -> bool:
        return self._backend.ping()


def verify_magic_bytes(data: bytes, mime_type: str) -> bool:
    """Pure-Python file signature verification (zero C/C++ document parsers)."""
    if not data:
        return False
    if mime_type == "application/pdf":
        return data[:5] == b"%PDF-"
    if mime_type == "image/png":
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if mime_type == "image/jpeg":
        return data[:3] == b"\xff\xd8\xff"
    if mime_type in {"text/plain", "text/csv"}:
        if b"\x00" in data[:8192]:
            return False
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    if mime_type == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
        return _zip_contains_entry(data, "word/document.xml")
    if mime_type == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
        return _zip_contains_entry(data, "xl/workbook.xml")
    return False


def _zip_contains_entry(data: bytes, required_member: str) -> bool:
    if data[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = set(zf.namelist())
            return required_member in names
    except zipfile.BadZipFile:
        return False

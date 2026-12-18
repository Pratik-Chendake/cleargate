"""Pre-flight magic-byte verification, zip-bomb guard, and hardened XML parser."""

from __future__ import annotations

import io
import os
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from lxml import etree

from app.extractors.exceptions import (
    CorruptedDocumentError,
    MagicByteMismatchError,
    UnsupportedFileTypeError,
    XMLDepthExceededError,
    XXEVulnerabilityError,
    ZipBombError,
)

MIME_PDF = "application/pdf"
MIME_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
MIME_XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
MIME_TXT = "text/plain"
MIME_CSV = "text/csv"

SUPPORTED_EXTRACTOR_MIMES: frozenset[str] = frozenset(
    {MIME_PDF, MIME_DOCX, MIME_XLSX, MIME_TXT, MIME_CSV}
)

# Pre-flight archive & XML security limits
MAX_COMPRESSION_RATIO: float = 100.0
MAX_UNCOMPRESSED_BYTES: int = 262_144_000  # 250 MiB (250 * 1024 * 1024)
MAX_ZIP_ENTRIES: int = 1_000
MAX_XML_DEPTH: int = 64

_ZIP_LOCAL_HEADER = b"PK\x03\x04"
_ZIP_EMPTY_HEADER = b"PK\x05\x06"
_PDF_HEADER = b"%PDF-"

_BINARY_SIGNATURES: tuple[bytes, ...] = (
    _PDF_HEADER,
    _ZIP_LOCAL_HEADER,
    _ZIP_EMPTY_HEADER,
    b"PK\x07\x08",
    b"MZ",
    b"\x7fELF",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"II*\x00",
    b"MM\x00*",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # Legacy OLE2 binary
)

_EXT_TO_MIME: dict[str, str] = {
    ".pdf": MIME_PDF,
    ".docx": MIME_DOCX,
    ".xlsx": MIME_XLSX,
    ".txt": MIME_TXT,
    ".csv": MIME_CSV,
}


@dataclass(frozen=True, slots=True)
class ZipPreflightResult:
    """Validated OOXML archive contents loaded safely in memory."""

    entries: dict[str, bytes]
    total_uncompressed_bytes: int
    entry_count: int
    max_entry_ratio: float
    archive_ratio: float


def _has_zip_traversal(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    parts = PurePosixPath(normalized).parts
    return ".." in parts


def _read_zip_stream_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    remaining_budget: int,
    max_ratio: float,
) -> bytes:
    """Decompress a single ZIP entry incrementally while enforcing ratio & total byte caps."""
    if info.is_dir():
        return b""

    if info.file_size > remaining_budget:
        raise ZipBombError(
            f"Archive entry '{info.filename}' exceeds {MAX_UNCOMPRESSED_BYTES} byte limit"
        )

    if info.compress_size == 0 and info.file_size > 0:
        raise ZipBombError(f"Archive entry '{info.filename}' has zero compressed size")

    if info.compress_size > 0:
        declared_ratio = info.file_size / info.compress_size
        if declared_ratio > max_ratio:
            raise ZipBombError(
                f"Archive entry '{info.filename}' declared ratio {declared_ratio:.1f}:1 > {max_ratio:.0f}:1"
            )

    chunks: list[bytes] = []
    actual_bytes = 0
    chunk_size = 65_536
    try:
        with zf.open(info, "r") as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                actual_bytes += len(chunk)
                if actual_bytes > remaining_budget:
                    raise ZipBombError(
                        f"Archive uncompressed output exceeded {MAX_UNCOMPRESSED_BYTES} bytes"
                    )
                if info.compress_size > 0:
                    actual_ratio = actual_bytes / info.compress_size
                    if actual_ratio > max_ratio:
                        raise ZipBombError(
                            f"Archive entry '{info.filename}' actual ratio {actual_ratio:.1f}:1 > {max_ratio:.0f}:1"
                        )
                elif actual_bytes > 0:
                    raise ZipBombError(
                        f"Archive entry '{info.filename}' decompressed bytes with 0 compressed size"
                    )
                chunks.append(chunk)
    except ZipBombError:
        raise
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, ValueError) as exc:
        raise CorruptedDocumentError(f"Corrupted ZIP entry '{info.filename}': {exc}") from exc

    return b"".join(chunks)


def inspect_and_load_zip(
    data: bytes,
    *,
    max_ratio: float = MAX_COMPRESSION_RATIO,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_ZIP_ENTRIES,
) -> ZipPreflightResult:
    """Validate an OOXML ZIP archive against zip-bomb limits and load entries safely."""
    if not data.startswith((_ZIP_LOCAL_HEADER, _ZIP_EMPTY_HEADER)):
        raise MagicByteMismatchError("Input bytes do not start with a valid ZIP/OOXML signature")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except zipfile.BadZipFile as exc:
        raise CorruptedDocumentError(f"Invalid ZIP container: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ZipBombError(
                f"Archive contains {len(infos)} entries, exceeding limit of {max_entries}"
            )

        declared_total = sum(max(0, info.file_size) for info in infos)
        if declared_total > max_uncompressed_bytes:
            raise ZipBombError(
                f"Declared uncompressed size {declared_total} bytes exceeds {max_uncompressed_bytes}"
            )

        archive_size = max(len(data), 1)
        declared_archive_ratio = declared_total / archive_size
        if declared_archive_ratio > max_ratio:
            raise ZipBombError(
                f"Declared archive compression ratio {declared_archive_ratio:.1f}:1 > {max_ratio:.0f}:1"
            )

        entries: dict[str, bytes] = {}
        total_actual = 0
        max_entry_ratio = 0.0

        for info in infos:
            if _has_zip_traversal(info.filename):
                raise CorruptedDocumentError(
                    f"Unsafe path traversal entry in archive: '{info.filename}'"
                )
            remaining = max_uncompressed_bytes - total_actual
            payload = _read_zip_stream_bounded(
                zf,
                info,
                remaining_budget=remaining,
                max_ratio=max_ratio,
            )
            total_actual += len(payload)
            if info.compress_size > 0 and len(payload) > 0:
                max_entry_ratio = max(max_entry_ratio, len(payload) / info.compress_size)
            if not info.is_dir():
                entries[info.filename] = payload

        archive_ratio = total_actual / archive_size
        if archive_ratio > max_ratio:
            raise ZipBombError(
                f"Actual archive compression ratio {archive_ratio:.1f}:1 > {max_ratio:.0f}:1"
            )

        return ZipPreflightResult(
            entries=entries,
            total_uncompressed_bytes=total_actual,
            entry_count=len(infos),
            max_entry_ratio=max_entry_ratio,
            archive_ratio=archive_ratio,
        )


def safe_parse_xml(
    xml_bytes: bytes,
    *,
    max_depth: int = MAX_XML_DEPTH,
    part_name: str = "<xml>",
) -> etree._Element:
    """Validate XML with defusedxml (blocking XXE/DTD/depth>64) and parse with hardened lxml."""
    # Step 1: Streaming defusedxml validation (blocks <!DOCTYPE, <!ENTITY, external refs) + depth check.
    depth = 0
    try:
        context = DefusedET.iterparse(
            io.BytesIO(xml_bytes),
            events=("start", "end"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
        for event, elem in context:
            if event == "start":
                depth += 1
                if depth > max_depth:
                    raise XMLDepthExceededError(
                        f"XML nesting depth {depth} exceeds maximum {max_depth} in '{part_name}'"
                    )
            elif event == "end":
                depth -= 1
                elem.clear()
    except (XMLDepthExceededError, XXEVulnerabilityError):
        raise
    except DefusedXmlException as exc:
        raise XXEVulnerabilityError(
            f"Blocked unsafe XML construct in '{part_name}': {exc}"
        ) from exc
    except Exception as exc:
        raise CorruptedDocumentError(f"Malformed XML in '{part_name}': {exc}") from exc

    # Step 2: Parse validated bytes with hardened lxml parser (no entities, no DTD, no network).
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False,
        huge_tree=False,
    )
    try:
        return etree.fromstring(xml_bytes, parser=parser)
    except etree.XMLSyntaxError as exc:
        raise CorruptedDocumentError(f"XML syntax error in '{part_name}': {exc}") from exc


def _looks_like_text(data: bytes) -> bool:
    """Return True if bytes appear to be plain text rather than binary/executable/media."""
    if not data:
        return True
    for sig in _BINARY_SIGNATURES:
        if data.startswith(sig):
            return False
    # Allow UTF-16 with explicit BOM; reject NUL bytes otherwise.
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            data.decode("utf-16")
            return True
        except UnicodeDecodeError:
            return False
    if b"\x00" in data[:8192]:
        return False
    sample = data[:65536]
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # Check printable ratio under latin-1 (reject control-byte binaries)
        control_chars = sum(
            1 for b in sample if b < 32 and b not in (9, 10, 11, 12, 13)
        )
        return (control_chars / max(len(sample), 1)) <= 0.02


def _classify_ooxml_entries(entries: dict[str, bytes]) -> str:
    """Inspect validated ZIP entries to determine DOCX vs XLSX MIME type."""
    names = set(entries.keys())
    if "word/document.xml" in names:
        return MIME_DOCX
    if "xl/workbook.xml" in names:
        return MIME_XLSX

    ct_bytes = entries.get("[Content_Types].xml")
    if ct_bytes is not None:
        root = safe_parse_xml(ct_bytes, part_name="[Content_Types].xml")
        ct_xml = etree.tostring(root, encoding="unicode")
        if "wordprocessingml.document" in ct_xml:
            return MIME_DOCX
        if "spreadsheetml.sheet" in ct_xml:
            return MIME_XLSX

    raise UnsupportedFileTypeError(
        "ZIP archive is neither a valid DOCX nor a valid XLSX OOXML package"
    )


def sniff_mime_type(
    data: bytes,
    *,
    filename: str | None = None,
    expected_mime: str | None = None,
    zip_preflight: ZipPreflightResult | None = None,
) -> str:
    """Sniff true MIME type from magic bytes and validate against optional claimed metadata."""
    ext = os.path.splitext(filename.lower())[1] if filename else ""
    claimed_from_ext = _EXT_TO_MIME.get(ext) if ext else None

    if expected_mime is not None and expected_mime not in SUPPORTED_EXTRACTOR_MIMES:
        raise UnsupportedFileTypeError(f"Unsupported expected MIME type: {expected_mime}")
    if ext and claimed_from_ext is None:
        raise UnsupportedFileTypeError(f"Unsupported file extension: {ext}")

    detected: str
    if data.startswith(_PDF_HEADER):
        detected = MIME_PDF
    elif data.startswith((_ZIP_LOCAL_HEADER, _ZIP_EMPTY_HEADER)):
        loaded = zip_preflight or inspect_and_load_zip(data)
        detected = _classify_ooxml_entries(loaded.entries)
    elif _looks_like_text(data):
        if expected_mime == MIME_CSV or claimed_from_ext == MIME_CSV:
            detected = MIME_CSV
        else:
            detected = MIME_TXT
    else:
        raise UnsupportedFileTypeError("Unrecognized or binary file signature")

    if expected_mime is not None and detected != expected_mime:
        raise MagicByteMismatchError(
            f"Magic-byte detected type '{detected}' does not match claimed '{expected_mime}'"
        )
    if claimed_from_ext is not None and detected != claimed_from_ext:
        raise MagicByteMismatchError(
            f"Magic-byte detected type '{detected}' does not match filename extension '{ext}'"
        )

    return detected

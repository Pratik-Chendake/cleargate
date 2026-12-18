"""Fail-closed post-export forensic leak verifier for PDF, DOCX, XLSX, CSV, and TXT.

Re-opens exported artifacts from scratch using independent non-AGPL parsers
(pikepdf, pypdfium2, pdfplumber, optional pdftotext, defusedxml/hardened lxml,
openpyxl, and fresh OCR over redacted coordinates) and raises
``ForensicVerificationError`` (``DOC_REDACTION_VERIFICATION_FAILED``) on any
residual leak, metadata remnant, hidden layer, or verification failure.

Zero raw PII is ever placed in logs, VerificationReport.errors, or exceptions.
"""

from __future__ import annotations

import csv
import functools
import hashlib
import io
import logging
import re
import shutil
import subprocess
import unicodedata
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from PIL import Image
from pydantic import BaseModel, ConfigDict, Field, model_validator

logger = logging.getLogger(__name__)

DOC_REDACTION_VERIFICATION_FAILED = "DOC_REDACTION_VERIFICATION_FAILED"

DEFAULT_MAX_ZIP_ENTRIES = 1_000
DEFAULT_MAX_ZIP_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
DEFAULT_MAX_ZIP_RATIO = 100.0
DEFAULT_OCR_DPI = 300
DEFAULT_OCR_CROP_PAD_PX = 2
MIN_COMPACT_TARGET_LEN = 6

SupportedFormat = Literal["pdf", "docx", "xlsx", "csv", "txt"]

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u00ad]")
_WHITESPACE_RE = re.compile(r"\s+")
_COMPACT_STRIP_RE = re.compile(r"[\s\-_./]+")
_PDF_EOF_RE = re.compile(rb"%%EOF")
_PDF_STARTXREF_RE = re.compile(rb"startxref")
_XML_DOCTYPE_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_PDF_FORBIDDEN_ROOT_KEYS: tuple[tuple[str, str, str], ...] = (
    ("/Outlines", "hidden", "pdf_residual_outlines"),
    ("/AcroForm", "hidden", "pdf_residual_acroform"),
    ("/OCProperties", "hidden", "pdf_residual_oc_properties"),
    ("/JavaScript", "hidden", "pdf_residual_root_javascript"),
    ("/JS", "hidden", "pdf_residual_root_js"),
    ("/AA", "hidden", "pdf_residual_root_aa"),
    ("/OpenAction", "hidden", "pdf_residual_open_action"),
    ("/EmbeddedFiles", "hidden", "pdf_residual_root_embedded_files"),
    ("/StructTreeRoot", "hidden", "pdf_residual_struct_tree_root"),
)

_PDF_ACTIVE_ACTION_SUBTYPES = frozenset({"/JavaScript", "/Launch", "/SubmitForm", "/ImportData"})

_DOCX_METADATA_PARTS = frozenset({"docprops/core.xml", "docprops/custom.xml"})
_DOCX_FORBIDDEN_EXACT_PARTS = frozenset(
    {
        "word/comments.xml",
        "word/commentsextended.xml",
        "word/commentsids.xml",
        "word/commentsextensible.xml",
        "word/footnotes.xml",
        "word/endnotes.xml",
        "word/vbaproject.bin",
        "word/vbadata.xml",
    }
)
_DOCX_FORBIDDEN_PREFIXES = (
    "word/embeddings/",
    "word/activex/",
    "customxml/",
    "docprops/thumbnail.",
)
_DOCX_REVISION_TAGS = frozenset(
    {
        "ins",
        "del",
        "deltext",
        "movefrom",
        "moveto",
        "movefromrangestart",
        "movefromrangeend",
        "movetorangestart",
        "movetorangeend",
    }
)
_DOCX_COMMENT_TAGS = frozenset({"commentrangestart", "commentrangeend", "commentreference", "comment"})
_DOCX_HIDDEN_RUN_TAGS = frozenset({"vanish", "webhidden"})

_XLSX_METADATA_PARTS = frozenset({"docprops/core.xml", "docprops/custom.xml"})
_XLSX_FORBIDDEN_EXACT_PARTS = frozenset({"xl/vbaproject.bin", "xl/vbadata.xml"})
_XLSX_FORBIDDEN_PREFIXES = (
    "xl/threadedcomments/",
    "xl/persons/",
    "xl/embeddings/",
    "xl/revisions/",
    "xl/activex/",
    "xl/externallinks/",
    "customxml/",
    "docprops/thumbnail.",
)
_OWASP_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")


class BBoxNormalized(BaseModel):
    """Normalized page bounding box matching contracts/worker_schemas.json."""

    model_config = ConfigDict(extra="forbid")

    x0: float = Field(ge=0.0, le=1.0)
    y0: float = Field(ge=0.0, le=1.0)
    x1: float = Field(ge=0.0, le=1.0)
    y1: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_bounds(self) -> BBoxNormalized:
        if self.x1 < self.x0 or self.y1 < self.y0:
            raise ValueError("bbox coordinates must satisfy x1 >= x0 and y1 >= y0")
        return self


class RedactionDecisionRef(BaseModel):
    """Contract-compatible subset/mirror of RedactionDecision in worker_schemas.json."""

    model_config = ConfigDict(extra="forbid")

    entity_id: str | None = None
    page_number: int = Field(ge=1)
    bbox: BBoxNormalized
    entity_type: str
    action: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]
    masked_replacement: str | None = None
    label_text: str | None = None
    is_manual_box: bool = False


class VerificationReport(BaseModel):
    """Strict VerificationReport matching contracts/worker_schemas.json."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    residual_matches: int = Field(ge=0)
    metadata_stripped: bool
    hidden_layers_stripped: bool
    ocr_recheck_passed: bool
    errors: list[str] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RedactedTargetSpec:
    """Target string that must NOT survive sanitization in any form."""

    value: str
    case_sensitive: bool = False
    match_compact: bool = True
    entity_type: str | None = None


@dataclass(frozen=True, slots=True)
class _CompiledTarget:
    index: int
    fingerprint: str
    raw_norm: str
    collapsed: str
    compact: str | None
    case_sensitive: bool


@runtime_checkable
class OCREngineProtocol(Protocol):
    """Duck-typed OCR engine interface compatible with worker OCR engines."""

    def extract_text(self, image: Image.Image) -> str: ...


try:
    from app.redaction.models import ForensicVerificationError as _BaseForensicVerificationError
except ImportError:  # pragma: no cover - standalone fallback
    _BaseForensicVerificationError = RuntimeError  # type: ignore[misc,assignment]


class ForensicVerificationError(_BaseForensicVerificationError):  # type: ignore[valid-type,misc]
    """Fail-closed exception raised when post-export forensic verification fails."""

    code: str = DOC_REDACTION_VERIFICATION_FAILED
    error_code: str = DOC_REDACTION_VERIFICATION_FAILED

    def __init__(
        self,
        message: str,
        report: VerificationReport,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.report = report
        self.details = details or {
            "residual_matches": report.residual_matches,
            "metadata_stripped": report.metadata_stripped,
            "hidden_layers_stripped": report.hidden_layers_stripped,
            "ocr_recheck_passed": report.ocr_recheck_passed,
            "error_count": len(report.errors),
        }


def _normalize_text(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", nfkc)


def _collapse_ws(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()


def _compact_alnum(text: str) -> str:
    return _COMPACT_STRIP_RE.sub("", text).lower()


def _target_fingerprint(value: str) -> str:
    """Non-reversible short digest for zero-PII diagnostic codes."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def _compile_targets(targets: Sequence[str | RedactedTargetSpec]) -> list[_CompiledTarget]:
    compiled: list[_CompiledTarget] = []
    for idx, item in enumerate(targets):
        spec = item if isinstance(item, RedactedTargetSpec) else RedactedTargetSpec(value=item)
        norm = _normalize_text(spec.value)
        collapsed = _collapse_ws(norm)
        if not collapsed:
            continue
        compact_candidate = _compact_alnum(norm)
        compact = (
            compact_candidate
            if spec.match_compact and len(compact_candidate) >= MIN_COMPACT_TARGET_LEN
            else None
        )
        compiled.append(
            _CompiledTarget(
                index=idx,
                fingerprint=_target_fingerprint(spec.value),
                raw_norm=norm,
                collapsed=collapsed if spec.case_sensitive else collapsed.lower(),
                compact=compact,
                case_sensitive=spec.case_sensitive,
            )
        )
    return compiled


def _find_target_matches(haystack: str, targets: Sequence[_CompiledTarget]) -> list[_CompiledTarget]:
    if not haystack or not targets:
        return []
    norm = _normalize_text(haystack)
    collapsed_exact = _collapse_ws(norm)
    collapsed_lower = collapsed_exact.lower()
    compact_haystack = _compact_alnum(norm)

    hits: list[_CompiledTarget] = []
    for target in targets:
        needle_haystack = collapsed_exact if target.case_sensitive else collapsed_lower
        if target.collapsed in needle_haystack:
            hits.append(target)
            continue
        if target.compact is not None and target.compact in compact_haystack:
            hits.append(target)
    return hits


def _xml_localname(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def _safe_parse_xml(raw_bytes: bytes, *, require_defusedxml: bool = False) -> Any:
    """Parse XML securely rejecting DTD/ENTITY declarations."""
    if _XML_DOCTYPE_OR_ENTITY_RE.search(raw_bytes):
        raise ValueError("xml_forbidden_doctype_or_entity")

    try:
        from defusedxml import ElementTree as DefusedET  # type: ignore[import-untyped]

        return DefusedET.fromstring(raw_bytes)
    except ImportError:
        if require_defusedxml:
            raise ImportError("defusedxml_not_installed")
        from lxml import etree  # type: ignore[import-untyped]

        parser = etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            dtd_validation=False,
            load_dtd=False,
            huge_tree=False,
        )
        return etree.fromstring(raw_bytes, parser=parser)


def _check_zip_bomb(
    zf: zipfile.ZipFile,
    *,
    max_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_uncompressed_bytes: int = DEFAULT_MAX_ZIP_UNCOMPRESSED_BYTES,
    max_ratio: float = DEFAULT_MAX_ZIP_RATIO,
) -> list[str]:
    errors: list[str] = []
    infos = zf.infolist()
    if len(infos) > max_entries:
        errors.append(f"ooxml_zip_too_many_entries:{len(infos)}")
        return errors

    total_uncompressed = 0
    total_compressed = 0
    for info in infos:
        if info.file_size < 0 or info.compress_size < 0:
            errors.append("ooxml_zip_negative_size")
            return errors
        total_uncompressed += info.file_size
        total_compressed += info.compress_size
        if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
            errors.append("ooxml_zip_ratio_exceeded")
            return errors
        if total_uncompressed > max_uncompressed_bytes:
            errors.append("ooxml_zip_uncompressed_limit_exceeded")
            return errors

    if total_compressed > 0 and (total_uncompressed / total_compressed) > max_ratio:
        errors.append("ooxml_zip_total_ratio_exceeded")
    return errors


def _coerce_decisions(
    decisions: Sequence[RedactionDecisionRef | Mapping[str, Any] | Any],
) -> list[RedactionDecisionRef]:
    coerced: list[RedactionDecisionRef] = []
    for item in decisions:
        if isinstance(item, RedactionDecisionRef):
            coerced.append(item)
        elif isinstance(item, BaseModel):
            coerced.append(RedactionDecisionRef.model_validate(item.model_dump()))
        elif isinstance(item, Mapping):
            coerced.append(RedactionDecisionRef.model_validate(dict(item)))
        else:
            raise TypeError(f"Unsupported redaction decision type: {type(item).__name__}")
    return coerced


def _invoke_ocr_engine(engine: Any, image: Image.Image) -> str:
    """Invoke a callable, RapidOCR, pytesseract, or OCREngineProtocol adapter."""
    if callable(engine) and not hasattr(engine, "extract_text") and not hasattr(engine, "recognize"):
        out = engine(image)
        return _flatten_ocr_output(out)
    if hasattr(engine, "extract_text"):
        return _flatten_ocr_output(engine.extract_text(image))
    if hasattr(engine, "recognize"):
        return _flatten_ocr_output(engine.recognize(image))
    if hasattr(engine, "ocr"):
        return _flatten_ocr_output(engine.ocr(image))
    if callable(engine):
        return _flatten_ocr_output(engine(image))
    raise TypeError("Unsupported OCR engine interface")


def _is_expected_burn_label(ocr_text: str, dec: RedactionDecisionRef) -> bool:
    """Return True when OCR text inside a blackout box matches an allowed burn-in label."""
    cleaned = re.sub(r"[^A-Z0-9]", "", _collapse_ws(ocr_text).upper())
    if not cleaned:
        return True

    entity_norm = re.sub(r"[^A-Z0-9]", "", dec.entity_type.upper())
    allowed_labels = {
        "REDACTED",
        f"{entity_norm}REDACTED",
        f"{entity_norm}MASKED",
        entity_norm,
    }
    if dec.label_text:
        allowed_labels.add(re.sub(r"[^A-Z0-9]", "", dec.label_text.upper()))
    if dec.masked_replacement:
        allowed_labels.add(re.sub(r"[^A-Z0-9]", "", dec.masked_replacement.upper()))

    for label in allowed_labels:
        if not label:
            continue
        if cleaned == label or (len(cleaned) >= 4 and label.startswith(cleaned)):
            return True
    return False


def _flatten_ocr_output(out: Any) -> str:
    if out is None:
        return ""
    if isinstance(out, str):
        return out
    if isinstance(out, tuple) and len(out) >= 1 and isinstance(out[0], list):
        # RapidOCR returns ([(quad, text, score), ...], elapse)
        out = out[0]
    if isinstance(out, list):
        parts: list[str] = []
        for item in out:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, (list, tuple)) and len(item) >= 2 and isinstance(item[1], str):
                parts.append(item[1])
            elif hasattr(item, "text") and isinstance(item.text, str):
                parts.append(item.text)
        return " ".join(parts)
    if hasattr(out, "page_text") and isinstance(out.page_text, str):
        return out.page_text
    if hasattr(out, "text") and isinstance(out.text, str):
        return out.text
    return str(out)


@functools.lru_cache(maxsize=1)
def _resolve_default_ocr_engine() -> Callable[[Image.Image], str] | None:
    """Resolve an offline local OCR engine singleton if installed (no network calls)."""
    try:
        import numpy as np
        from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-untyped]

        rapid = RapidOCR()

        def _run_rapid(img: Image.Image) -> str:
            res, _ = rapid(np.asarray(img.convert("RGB")))
            return _flatten_ocr_output(res)

        return _run_rapid
    except ImportError:
        pass

    if shutil.which("tesseract"):
        try:
            import pytesseract  # type: ignore[import-not-found]

            def _run_tess(img: Image.Image) -> str:
                return str(pytesseract.image_to_string(img))

            return _run_tess
        except ImportError:
            def _run_tess_cli(img: Image.Image) -> str:
                buf = io.BytesIO()
                img.save(buf, format="PNG")
                proc = subprocess.run(
                    ["tesseract", "stdin", "stdout", "--psm", "6"],
                    input=buf.getvalue(),
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                return proc.stdout.decode("utf-8", errors="replace") if proc.returncode == 0 else ""

            return _run_tess_cli

    return None


@dataclass
class _VerificationAccumulator:
    residual_matches: int = 0
    metadata_stripped: bool = True
    hidden_layers_stripped: bool = True
    ocr_recheck_passed: bool = True
    errors: list[str] | None = None

    def __post_init__(self) -> None:
        if self.errors is None:
            self.errors = []

    def add_error(self, code: str) -> None:
        assert self.errors is not None
        if code not in self.errors:
            self.errors.append(code)

    def record_target_hits(
        self,
        hits: Sequence[_CompiledTarget],
        *,
        prefix: str,
        count_as_ocr_fail: bool = False,
    ) -> None:
        for hit in hits:
            self.residual_matches += 1
            self.add_error(f"{prefix}:target_idx={hit.index}:fp={hit.fingerprint}")
        if hits and count_as_ocr_fail:
            self.ocr_recheck_passed = False

    def build_report(self) -> VerificationReport:
        assert self.errors is not None
        passed = (
            self.residual_matches == 0
            and self.metadata_stripped
            and self.hidden_layers_stripped
            and self.ocr_recheck_passed
            and len(self.errors) == 0
        )
        return VerificationReport(
            passed=passed,
            residual_matches=self.residual_matches,
            metadata_stripped=self.metadata_stripped,
            hidden_layers_stripped=self.hidden_layers_stripped,
            ocr_recheck_passed=self.ocr_recheck_passed,
            errors=list(self.errors),
        )


class PostExportVerifier:
    """Fail-closed forensic leak verifier for sanitized document exports."""

    def __init__(
        self,
        *,
        ocr_engine: Any | None = None,
        ocr_dpi: int = DEFAULT_OCR_DPI,
        ocr_crop_pad_px: int = DEFAULT_OCR_CROP_PAD_PX,
        require_ocr_for_redactions: bool = True,
        require_zero_native_text_on_touched_pages: bool = True,
        require_defusedxml: bool = False,
        enable_pdftotext: bool = True,
        allow_negative_numbers_in_csv: bool = False,
    ) -> None:
        self._ocr_engine = ocr_engine
        self._ocr_dpi = ocr_dpi
        self._ocr_crop_pad_px = ocr_crop_pad_px
        self._require_ocr_for_redactions = require_ocr_for_redactions
        self._require_zero_native_text_on_touched_pages = require_zero_native_text_on_touched_pages
        self._require_defusedxml = require_defusedxml
        self._enable_pdftotext = enable_pdftotext
        self._allow_negative_numbers_in_csv = allow_negative_numbers_in_csv

    def __call__(
        self,
        exported_path: str | Path,
        decisions: Sequence[RedactionDecisionRef | Mapping[str, Any] | Any] = (),
        *,
        redacted_targets: Sequence[str | RedactedTargetSpec] = (),
        file_format: SupportedFormat | str | None = None,
        raise_on_fail: bool = True,
    ) -> VerificationReport:
        """Callable hook compatible with ``PdfForensicSanitizer(post_verifier=...)``."""
        return self.verify(
            exported_path,
            file_format=file_format,
            redacted_targets=redacted_targets,
            decisions=decisions,
            raise_on_fail=raise_on_fail,
        )

    def verify(
        self,
        exported_path: str | Path,
        *,
        file_format: SupportedFormat | str | None = None,
        redacted_targets: Sequence[str | RedactedTargetSpec] = (),
        decisions: Sequence[RedactionDecisionRef | Mapping[str, Any] | Any] = (),
        raise_on_fail: bool = True,
    ) -> VerificationReport:
        """Re-open ``exported_path`` from scratch and perform all forensic checks.

        Raises ``ForensicVerificationError`` (``DOC_REDACTION_VERIFICATION_FAILED``)
        when ``raise_on_fail=True`` and any check fails.
        """
        path = Path(exported_path)
        acc = _VerificationAccumulator()

        if not path.is_file():
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.ocr_recheck_passed = False
            acc.add_error("exported_file_missing")
            return self._finalize(acc, raise_on_fail=raise_on_fail)

        if path.stat().st_size == 0:
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.ocr_recheck_passed = False
            acc.add_error("exported_file_empty")
            return self._finalize(acc, raise_on_fail=raise_on_fail)

        fmt = self._resolve_format(path, file_format)
        if fmt is None:
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.ocr_recheck_passed = False
            acc.add_error("unsupported_export_format")
            return self._finalize(acc, raise_on_fail=raise_on_fail)

        try:
            compiled_targets = _compile_targets(redacted_targets)
            coerced_decisions = _coerce_decisions(decisions)
        except (ValueError, TypeError) as exc:
            acc.add_error(f"invalid_verification_inputs:{type(exc).__name__}")
            return self._finalize(acc, raise_on_fail=raise_on_fail)

        try:
            if fmt == "pdf":
                self._verify_pdf(path, compiled_targets, coerced_decisions, acc)
            elif fmt == "docx":
                self._verify_docx(path, compiled_targets, acc)
            elif fmt == "xlsx":
                self._verify_xlsx(path, compiled_targets, acc)
            elif fmt == "csv":
                self._verify_csv(path, compiled_targets, acc)
            elif fmt == "txt":
                self._verify_txt(path, compiled_targets, acc)
        except Exception as exc:  # noqa: BLE001 - fail-closed on any unexpected parser crash
            logger.warning("Forensic verification aborted with parser error: %s", type(exc).__name__)
            acc.add_error(f"verification_internal_failure:{type(exc).__name__}")

        return self._finalize(acc, raise_on_fail=raise_on_fail)

    def _finalize(
        self,
        acc: _VerificationAccumulator,
        *,
        raise_on_fail: bool,
    ) -> VerificationReport:
        report = acc.build_report()
        if not report.passed and raise_on_fail:
            raise ForensicVerificationError(
                "Post-export forensic verification failed",
                report=report,
            )
        return report

    @staticmethod
    def _resolve_format(path: Path, explicit: str | None) -> SupportedFormat | None:
        if explicit is not None:
            norm = explicit.strip().lower().lstrip(".")
            if norm in ("pdf", "docx", "xlsx", "csv", "txt"):
                return norm  # type: ignore[return-value]
            return None

        suffix = path.suffix.lower().lstrip(".")
        if suffix in ("pdf", "docx", "xlsx", "csv", "txt"):
            return suffix  # type: ignore[return-value]
        return None

    # ------------------------------------------------------------------
    # PDF Verification
    # ------------------------------------------------------------------
    def _verify_pdf(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        decisions: Sequence[RedactionDecisionRef],
        acc: _VerificationAccumulator,
    ) -> None:
        raw_bytes = path.read_bytes()
        if not raw_bytes.startswith(b"%PDF-"):
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.ocr_recheck_passed = False
            acc.add_error("pdf_invalid_magic_bytes")
            return

        eof_count = len(_PDF_EOF_RE.findall(raw_bytes))
        if eof_count != 1:
            acc.hidden_layers_stripped = False
            acc.add_error(f"pdf_incremental_history_eof_count:{eof_count}")

        startxref_count = len(_PDF_STARTXREF_RE.findall(raw_bytes))
        if startxref_count != 1:
            acc.hidden_layers_stripped = False
            acc.add_error(f"pdf_startxref_count:{startxref_count}")

        self._inspect_pdf_structure_pikepdf(path, targets, acc)
        native_extractors_ok, page_texts = self._extract_pdf_native_text(path, targets, acc)
        if not native_extractors_ok:
            acc.add_error("pdf_native_text_extractor_unavailable")

        active_decisions = [d for d in decisions if d.action != "IGNORE"]
        if self._require_zero_native_text_on_touched_pages and active_decisions:
            touched_pages = {d.page_number for d in active_decisions}
            for page_num in sorted(touched_pages):
                for extractor_name, per_page in page_texts.items():
                    if page_num in per_page and per_page[page_num].strip():
                        acc.hidden_layers_stripped = False
                        acc.add_error(
                            f"pdf_touched_page_has_native_text:extractor={extractor_name}:page={page_num}"
                        )

        self._recheck_pdf_ocr(path, targets, active_decisions, page_texts, acc)

    def _inspect_pdf_structure_pikepdf(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        try:
            import pikepdf
        except ImportError:
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.add_error("missing_dependency:pikepdf")
            return

        with pikepdf.Pdf.open(path) as pdf:
            # 1. Trailer /Info check
            if "/Info" in pdf.trailer:
                acc.metadata_stripped = False
                acc.add_error("pdf_residual_trailer_info")

            root = pdf.Root
            if "/Metadata" in root:
                acc.metadata_stripped = False
                acc.add_error("pdf_residual_root_xmp_metadata")

            for key, category, code in _PDF_FORBIDDEN_ROOT_KEYS:
                if key in root:
                    if category == "metadata":
                        acc.metadata_stripped = False
                    else:
                        acc.hidden_layers_stripped = False
                    acc.add_error(code)

            if "/Names" in root:
                names = root["/Names"]
                if isinstance(names, pikepdf.Dictionary):
                    if "/EmbeddedFiles" in names:
                        acc.hidden_layers_stripped = False
                        acc.add_error("pdf_residual_names_embedded_files")
                    if "/JavaScript" in names:
                        acc.hidden_layers_stripped = False
                        acc.add_error("pdf_residual_names_javascript")

            # 2. Per-page structural checks
            for page_idx, page in enumerate(pdf.pages, start=1):
                annots = page.get("/Annots")
                if annots is not None and len(annots) > 0:
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"pdf_residual_page_annots:page={page_idx}")
                if "/AA" in page:
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"pdf_residual_page_aa:page={page_idx}")
                if "/PieceInfo" in page:
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"pdf_residual_page_piece_info:page={page_idx}")

            # 3. Indirect object graph scan (hidden XMP, scripts, embedded files, raw streams)
            for obj in pdf.objects:
                if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                    obj_dict = obj if isinstance(obj, pikepdf.Dictionary) else obj.stream_dict
                    obj_type = str(obj_dict.get("/Type", ""))
                    obj_subtype = str(obj_dict.get("/Subtype", ""))
                    action_type = str(obj_dict.get("/S", ""))

                    if obj_type == "/Metadata" or obj_subtype == "/XML":
                        acc.metadata_stripped = False
                        acc.add_error("pdf_residual_metadata_object")
                    if (
                        obj_type in ("/EmbeddedFile", "/Filespec")
                        or obj_subtype == "/EmbeddedFile"
                    ):
                        acc.hidden_layers_stripped = False
                        acc.add_error("pdf_residual_embedded_file_object")
                    if (
                        "/JS" in obj_dict
                        or "/JavaScript" in obj_dict
                        or action_type in _PDF_ACTIVE_ACTION_SUBTYPES
                    ):
                        acc.hidden_layers_stripped = False
                        acc.add_error("pdf_residual_active_script_or_action")

                if isinstance(obj, pikepdf.Stream) and targets:
                    if str(obj.stream_dict.get("/Subtype", "")) == "/Image":
                        continue
                    try:
                        stream_bytes = obj.read_bytes()
                    except Exception:  # noqa: BLE001, S112 - unreadable/unsupported stream filter
                        continue
                    decoded = stream_bytes.decode("utf-8", errors="ignore")
                    hits = _find_target_matches(decoded, targets)
                    acc.record_target_hits(hits, prefix="pdf_stream_residual_match")

    def _extract_pdf_native_text(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> tuple[bool, dict[str, dict[int, str]]]:
        extractors_ran = 0
        page_texts: dict[str, dict[int, str]] = {}

        # 1. pypdfium2
        try:
            import pypdfium2 as pdfium  # type: ignore[import-untyped]

            extractors_ran += 1
            pdfium_pages: dict[int, str] = {}
            doc = pdfium.PdfDocument(str(path))
            try:
                for page_idx in range(len(doc)):
                    page_num = page_idx + 1
                    page = doc[page_idx]
                    textpage = page.get_textpage()
                    try:
                        txt = textpage.get_text_range() or ""
                    finally:
                        textpage.close()
                        page.close()
                    pdfium_pages[page_num] = txt
                    hits = _find_target_matches(txt, targets)
                    acc.record_target_hits(
                        hits,
                        prefix=f"pdf_native_text_residual_match:extractor=pypdfium2:page={page_num}",
                    )
            finally:
                doc.close()
            page_texts["pypdfium2"] = pdfium_pages
        except ImportError:
            pass

        # 2. pdfplumber
        try:
            import pdfplumber  # type: ignore[import-untyped]

            extractors_ran += 1
            plumber_pages: dict[int, str] = {}
            with pdfplumber.open(str(path)) as pdf:
                for page_idx, page in enumerate(pdf.pages, start=1):
                    txt = page.extract_text() or ""
                    plumber_pages[page_idx] = txt
                    hits = _find_target_matches(txt, targets)
                    acc.record_target_hits(
                        hits,
                        prefix=f"pdf_native_text_residual_match:extractor=pdfplumber:page={page_idx}",
                    )
            page_texts["pdfplumber"] = plumber_pages
        except ImportError:
            pass

        # 3. pdftotext CLI if present
        if self._enable_pdftotext:
            pdftotext_bin = shutil.which("pdftotext")
            if pdftotext_bin:
                extractors_ran += 1
                proc = subprocess.run(
                    [pdftotext_bin, "-enc", "UTF-8", str(path), "-"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if proc.returncode != 0:
                    acc.add_error(f"pdf_pdftotext_failed:rc={proc.returncode}")
                else:
                    hits = _find_target_matches(proc.stdout, targets)
                    acc.record_target_hits(
                        hits,
                        prefix="pdf_native_text_residual_match:extractor=pdftotext",
                    )

        return extractors_ran > 0, page_texts

    def _recheck_pdf_ocr(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        active_decisions: Sequence[RedactionDecisionRef],
        page_texts: Mapping[str, Mapping[int, str]],
        acc: _VerificationAccumulator,
    ) -> None:
        engine = self._ocr_engine if self._ocr_engine is not None else _resolve_default_ocr_engine()

        # Check if we need coordinate-level OCR recheck
        if active_decisions:
            if engine is None:
                if self._require_ocr_for_redactions:
                    acc.ocr_recheck_passed = False
                    acc.add_error("ocr_recheck_unavailable:no_ocr_engine_installed")
                return
            self._ocr_redacted_boxes(path, targets, active_decisions, engine, acc)
            return

        # No decision bboxes provided, but if OCR is available and pages look scanned with targets, scan them
        if targets and engine is not None:
            empty_pages = self._find_empty_native_pages(page_texts)
            if empty_pages:
                self._ocr_full_pages(path, targets, empty_pages, engine, acc)

    @staticmethod
    def _find_empty_native_pages(page_texts: Mapping[str, Mapping[int, str]]) -> list[int]:
        if not page_texts:
            return []
        first_extractor = next(iter(page_texts.values()))
        return [
            page_num
            for page_num in sorted(first_extractor.keys())
            if all(not per_page.get(page_num, "").strip() for per_page in page_texts.values())
        ]

    def _ocr_redacted_boxes(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        decisions: Sequence[RedactionDecisionRef],
        engine: Any,
        acc: _VerificationAccumulator,
    ) -> None:
        try:
            import pypdfium2 as pdfium  # type: ignore[import-untyped]
        except ImportError:
            acc.ocr_recheck_passed = False
            acc.add_error("missing_dependency:pypdfium2_for_ocr_recheck")
            return

        by_page: dict[int, list[tuple[int, RedactionDecisionRef]]] = {}
        for idx, dec in enumerate(decisions):
            by_page.setdefault(dec.page_number, []).append((idx, dec))

        scale = self._ocr_dpi / 72.0
        doc = pdfium.PdfDocument(str(path))
        try:
            total_pages = len(doc)
            for page_num, items in sorted(by_page.items()):
                if page_num < 1 or page_num > total_pages:
                    acc.ocr_recheck_passed = False
                    acc.add_error(f"ocr_recheck_page_out_of_range:page={page_num}")
                    continue

                page = doc[page_num - 1]
                try:
                    bitmap = page.render(scale=scale)
                    page_img = bitmap.to_pil().convert("RGB")
                finally:
                    page.close()

                width, height = page_img.size
                pad = self._ocr_crop_pad_px
                for dec_idx, dec in items:
                    px0 = max(0, int(dec.bbox.x0 * width) - pad)
                    py0 = max(0, int(dec.bbox.y0 * height) - pad)
                    px1 = min(width, int(dec.bbox.x1 * width) + pad)
                    py1 = min(height, int(dec.bbox.y1 * height) + pad)
                    if px1 <= px0 or py1 <= py0:
                        continue
                    crop = page_img.crop((px0, py0, px1, py1))
                    # Mathematically solid/uniform fills (e.g., #000000 blackout with zero luminance
                    # variance) cannot contain legible glyphs; only skip for real default OCR engines
                    # so injected test mock OCR callables always execute.
                    if self._ocr_engine is None and all(
                        lo == hi for lo, hi in crop.convert("RGB").getextrema()
                    ):
                        ocr_text = ""
                    else:
                        ocr_text = _invoke_ocr_engine(engine, crop)
                    if targets:
                        hits = _find_target_matches(ocr_text, targets)
                        acc.record_target_hits(
                            hits,
                            prefix=f"pdf_ocr_residual_match:page={page_num}:decision_idx={dec_idx}",
                            count_as_ocr_fail=True,
                        )
                    elif (
                        dec.action == "REDACT"
                        and len(_collapse_ws(ocr_text)) >= 4
                        and not _is_expected_burn_label(ocr_text, dec)
                    ):
                        # Blackout box without matching target list should yield only empty or burned label text
                        acc.residual_matches += 1
                        acc.ocr_recheck_passed = False
                        acc.add_error(
                            f"pdf_ocr_unexpected_text_in_blackout:page={page_num}:decision_idx={dec_idx}"
                        )
        finally:
            doc.close()

    def _ocr_full_pages(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        page_numbers: Sequence[int],
        engine: Any,
        acc: _VerificationAccumulator,
    ) -> None:
        try:
            import pypdfium2 as pdfium  # type: ignore[import-untyped]
        except ImportError:
            return

        scale = self._ocr_dpi / 72.0
        doc = pdfium.PdfDocument(str(path))
        try:
            total_pages = len(doc)
            for page_num in page_numbers:
                if page_num < 1 or page_num > total_pages:
                    continue
                page = doc[page_num - 1]
                try:
                    page_img = page.render(scale=scale).to_pil().convert("RGB")
                finally:
                    page.close()
                ocr_text = _invoke_ocr_engine(engine, page_img)
                hits = _find_target_matches(ocr_text, targets)
                acc.record_target_hits(
                    hits,
                    prefix=f"pdf_ocr_fullpage_residual_match:page={page_num}",
                    count_as_ocr_fail=True,
                )
        finally:
            doc.close()

    # ------------------------------------------------------------------
    # DOCX Verification
    # ------------------------------------------------------------------
    def _verify_docx(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        if not zipfile.is_zipfile(path):
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.add_error("docx_invalid_zip_archive")
            return

        with zipfile.ZipFile(path, "r") as zf:
            bomb_errors = _check_zip_bomb(zf)
            if bomb_errors:
                acc.hidden_layers_stripped = False
                for err in bomb_errors:
                    acc.add_error(err)
                return

            entries = zf.namelist()
            has_document_xml = False

            for name in entries:
                norm_name = name.replace("\\", "/").lstrip("/").lower()
                if norm_name == "word/document.xml":
                    has_document_xml = True

                if norm_name in _DOCX_METADATA_PARTS:
                    acc.metadata_stripped = False
                    acc.add_error(f"docx_residual_metadata_part:{norm_name}")

                if norm_name in _DOCX_FORBIDDEN_EXACT_PARTS or norm_name.startswith(
                    _DOCX_FORBIDDEN_PREFIXES
                ):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"docx_residual_forbidden_part:{norm_name}")

                if norm_name.startswith(("word/header", "word/footer")) and norm_name.endswith(".xml"):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"docx_residual_header_footer:{norm_name}")

                if not norm_name.endswith((".xml", ".rels")):
                    continue

                raw_xml = zf.read(name)
                try:
                    root = _safe_parse_xml(raw_xml, require_defusedxml=self._require_defusedxml)
                except Exception as exc:  # noqa: BLE001 - fail-closed on any malformed/unsafe XML
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"docx_xml_parse_failed:{norm_name}:{type(exc).__name__}")
                    continue

                if norm_name == "docprops/app.xml":
                    self._check_ooxml_app_xml_metadata(root, acc, prefix="docx")

                if norm_name.endswith(".xml"):
                    self._inspect_docx_xml_tree(root, norm_name, acc)

                # Check both extracted XML text and raw XML text for residual redacted targets
                if targets:
                    iter_text = " ".join(t for t in root.itertext() if t)
                    raw_text = raw_xml.decode("utf-8", errors="ignore")
                    seen_target_idxs: set[int] = set()
                    for candidate_text in (iter_text, raw_text):
                        hits = _find_target_matches(candidate_text, targets)
                        fresh_hits = [h for h in hits if h.index not in seen_target_idxs]
                        for h in fresh_hits:
                            seen_target_idxs.add(h.index)
                        acc.record_target_hits(
                            fresh_hits,
                            prefix=f"docx_residual_match:part={norm_name}",
                        )

            if not has_document_xml:
                acc.hidden_layers_stripped = False
                acc.add_error("docx_missing_document_xml")

    @staticmethod
    def _inspect_docx_xml_tree(
        root: Any,
        part_name: str,
        acc: _VerificationAccumulator,
    ) -> None:
        for elem in root.iter():
            tag_name = _xml_localname(str(elem.tag))
            if tag_name in _DOCX_REVISION_TAGS:
                acc.hidden_layers_stripped = False
                acc.add_error(f"docx_residual_revision_tag:{part_name}:{tag_name}")
            elif tag_name in _DOCX_COMMENT_TAGS:
                acc.hidden_layers_stripped = False
                acc.add_error(f"docx_residual_comment_tag:{part_name}:{tag_name}")
            elif tag_name in _DOCX_HIDDEN_RUN_TAGS:
                acc.hidden_layers_stripped = False
                acc.add_error(f"docx_residual_hidden_text_tag:{part_name}:{tag_name}")
            elif tag_name == "oleobject":
                acc.hidden_layers_stripped = False
                acc.add_error(f"docx_residual_ole_object:{part_name}")

            for attr_key in elem.attrib:
                attr_local = _xml_localname(str(attr_key))
                if attr_local.startswith("rsid"):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"docx_residual_rsid_attr:{part_name}")
                    break

    @staticmethod
    def _check_ooxml_app_xml_metadata(
        root: Any,
        acc: _VerificationAccumulator,
        *,
        prefix: str,
    ) -> None:
        sensitive_tags = {"company", "manager", "hyperlinkbase"}
        for elem in root.iter():
            if _xml_localname(str(elem.tag)) in sensitive_tags and (elem.text or "").strip():
                acc.metadata_stripped = False
                acc.add_error(f"{prefix}_residual_app_xml_metadata")
                break

    # ------------------------------------------------------------------
    # XLSX Verification
    # ------------------------------------------------------------------
    def _verify_xlsx(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        if not zipfile.is_zipfile(path):
            acc.metadata_stripped = False
            acc.hidden_layers_stripped = False
            acc.add_error("xlsx_invalid_zip_archive")
            return

        with zipfile.ZipFile(path, "r") as zf:
            bomb_errors = _check_zip_bomb(zf)
            if bomb_errors:
                acc.hidden_layers_stripped = False
                for err in bomb_errors:
                    acc.add_error(err)
                return

            entries = zf.namelist()
            has_workbook_xml = False

            for name in entries:
                norm_name = name.replace("\\", "/").lstrip("/").lower()
                if norm_name == "xl/workbook.xml":
                    has_workbook_xml = True

                if norm_name in _XLSX_METADATA_PARTS:
                    acc.metadata_stripped = False
                    acc.add_error(f"xlsx_residual_metadata_part:{norm_name}")

                if norm_name in _XLSX_FORBIDDEN_EXACT_PARTS or norm_name.startswith(
                    _XLSX_FORBIDDEN_PREFIXES
                ):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"xlsx_residual_forbidden_part:{norm_name}")

                if norm_name.startswith("xl/comments") and norm_name.endswith(".xml"):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"xlsx_residual_comments_part:{norm_name}")

                if not norm_name.endswith((".xml", ".rels")):
                    continue

                raw_xml = zf.read(name)
                try:
                    root = _safe_parse_xml(raw_xml, require_defusedxml=self._require_defusedxml)
                except Exception as exc:  # noqa: BLE001 - fail-closed on any malformed/unsafe XML
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"xlsx_xml_parse_failed:{norm_name}:{type(exc).__name__}")
                    continue

                if norm_name == "docprops/app.xml":
                    self._check_ooxml_app_xml_metadata(root, acc, prefix="xlsx")

                if norm_name == "xl/workbook.xml":
                    self._inspect_xlsx_workbook_xml(root, acc)

                if targets:
                    iter_text = " ".join(t for t in root.itertext() if t)
                    raw_text = raw_xml.decode("utf-8", errors="ignore")
                    seen_target_idxs: set[int] = set()
                    for candidate_text in (iter_text, raw_text):
                        hits = _find_target_matches(candidate_text, targets)
                        fresh_hits = [h for h in hits if h.index not in seen_target_idxs]
                        for h in fresh_hits:
                            seen_target_idxs.add(h.index)
                        acc.record_target_hits(
                            fresh_hits,
                            prefix=f"xlsx_residual_match:part={norm_name}",
                        )

            if not has_workbook_xml:
                acc.hidden_layers_stripped = False
                acc.add_error("xlsx_missing_workbook_xml")

        # Secondary openpyxl check if installed
        self._inspect_xlsx_openpyxl(path, targets, acc)

    @staticmethod
    def _inspect_xlsx_workbook_xml(root: Any, acc: _VerificationAccumulator) -> None:
        for elem in root.iter():
            tag_name = _xml_localname(str(elem.tag))
            if tag_name == "sheet":
                state = str(elem.attrib.get("state", "visible")).strip().lower()
                if state in ("hidden", "veryhidden"):
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"xlsx_residual_hidden_sheet:state={state}")
            elif tag_name == "definedname":
                acc.hidden_layers_stripped = False
                acc.add_error("xlsx_residual_defined_name")

    @staticmethod
    def _inspect_xlsx_openpyxl(
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        try:
            import openpyxl  # type: ignore[import-untyped]
        except ImportError:
            return

        try:
            wb = openpyxl.load_workbook(path, data_only=False)
        except Exception as exc:  # noqa: BLE001 - fail-closed on corrupt/unreadable workbook
            acc.hidden_layers_stripped = False
            acc.add_error(f"xlsx_openpyxl_open_failed:{type(exc).__name__}")
            return
        try:
            if len(wb.defined_names) > 0:
                acc.hidden_layers_stripped = False
                acc.add_error("xlsx_openpyxl_residual_defined_names")

            for sheet_idx, ws in enumerate(wb.worksheets, start=1):
                if ws.sheet_state != "visible":
                    acc.hidden_layers_stripped = False
                    acc.add_error(f"xlsx_openpyxl_hidden_sheet:idx={sheet_idx}:state={ws.sheet_state}")
                for row in ws.iter_rows(values_only=False):
                    for cell in row:
                        if cell.comment is not None:
                            acc.hidden_layers_stripped = False
                            acc.add_error(f"xlsx_openpyxl_residual_comment:sheet={sheet_idx}")
                        if targets and cell.value is not None:
                            hits = _find_target_matches(str(cell.value), targets)
                            acc.record_target_hits(
                                hits,
                                prefix=f"xlsx_openpyxl_residual_match:sheet={sheet_idx}",
                            )
        finally:
            wb.close()

    # ------------------------------------------------------------------
    # CSV & TXT Verification
    # ------------------------------------------------------------------
    def _verify_csv(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        raw_bytes = path.read_bytes()
        if b"\x00" in raw_bytes:
            acc.hidden_layers_stripped = False
            acc.add_error("csv_contains_nul_bytes")

        text = raw_bytes.decode("utf-8", errors="replace")
        hits = _find_target_matches(text, targets)
        acc.record_target_hits(hits, prefix="csv_residual_match")

        reader = csv.reader(io.StringIO(text))
        for row_idx, row in enumerate(reader, start=1):
            for col_idx, cell in enumerate(row, start=1):
                stripped = cell.lstrip(" \n\v\f")
                has_prefix = cell.startswith(_OWASP_CSV_FORMULA_PREFIXES) or (
                    bool(stripped) and stripped.startswith(_OWASP_CSV_FORMULA_PREFIXES)
                )
                if not has_prefix:
                    continue
                if self._allow_negative_numbers_in_csv and _PURE_NEGATIVE_NUMBER_RE.match(cell):
                    continue
                acc.hidden_layers_stripped = False
                acc.add_error(f"csv_unescaped_formula_prefix:row={row_idx}:col={col_idx}")

    def _verify_txt(
        self,
        path: Path,
        targets: Sequence[_CompiledTarget],
        acc: _VerificationAccumulator,
    ) -> None:
        raw_bytes = path.read_bytes()
        if b"\x00" in raw_bytes:
            acc.hidden_layers_stripped = False
            acc.add_error("txt_contains_nul_bytes")

        text = raw_bytes.decode("utf-8", errors="replace")
        hits = _find_target_matches(text, targets)
        acc.record_target_hits(hits, prefix="txt_residual_match")


def verify_exported_artifact(
    exported_path: str | Path,
    *,
    file_format: SupportedFormat | str | None = None,
    redacted_targets: Sequence[str | RedactedTargetSpec] = (),
    decisions: Sequence[RedactionDecisionRef | Mapping[str, Any] | Any] = (),
    ocr_engine: Any | None = None,
    raise_on_fail: bool = True,
) -> VerificationReport:
    """Convenience wrapper around ``PostExportVerifier.verify``."""
    verifier = PostExportVerifier(ocr_engine=ocr_engine)
    return verifier.verify(
        exported_path,
        file_format=file_format,
        redacted_targets=redacted_targets,
        decisions=decisions,
        raise_on_fail=raise_on_fail,
    )

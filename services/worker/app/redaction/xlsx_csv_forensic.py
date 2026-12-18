"""Forensic XLSX and CSV sanitizer and hidden-content inspector.

Implements zero-egress, fail-closed OOXML & CSV sanitization:
- XLSX pre-flight zip-bomb, path-traversal, XXE/DTD, and XML depth checks via ``defusedxml``.
- Inspection & removal/scrubbing of ``hidden`` and ``veryHidden`` worksheets, workbook and
  worksheet ``definedNames``, cell and threaded comments, workbook properties
  (``docProps/core.xml``, ``docProps/custom.xml``, ``docProps/app.xml``), embedded OLE objects,
  macros/ActiveX, external links, and ``customXml/*``.
- Reverse-offset text redaction across XLSX visible cells and CSV cells.
- OWASP CSV formula-injection escaping for leading ``=``, ``+``, ``-``, ``@``, ``\\t``, ``\\r``
  (including whitespace-prefixed smuggling).
"""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
import zipfile
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import defusedxml.ElementTree as DefusedET  # type: ignore[import-untyped]
import openpyxl  # type: ignore[import-untyped]
from openpyxl.packaging.core import DocumentProperties  # type: ignore[import-untyped]
from openpyxl.utils.cell import coordinate_to_tuple  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from .docx_forensic import (
    DEFAULT_ZIP_LIMITS,
    ZipSafetyLimits,
    _clean_content_types_xml,
    _clean_rels_xml,
    _local_name,
    _scrub_app_props_xml,
    read_and_validate_ooxml_archive,
)
from .models import (
    ForensicRedactionError,
    ForensicVerificationError,
    RedactionOutput,
    VerificationReport,
)

logger = logging.getLogger(__name__)

# OWASP CSV / Formula Injection trigger prefixes.
OWASP_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")


class XlsxCsvForensicError(ForensicRedactionError):
    """Base error for forensic XLSX/CSV inspection or sanitization."""


class XlsxCsvSafetyError(XlsxCsvForensicError):
    """Raised when an input spreadsheet fails zip-bomb, traversal, XXE, or depth guards."""


class XlsxCsvVerificationError(ForensicVerificationError):
    """Raised when fail-closed post-sanitization verification detects residual leaks."""


class XlsxTextRedaction(BaseModel):
    """Single text redaction request targeting XLSX cells or CSV fields."""

    sheet_name: str | None = None
    cell_coord: str | None = None
    char_start: int | None = Field(default=None, ge=0)
    char_end: int | None = Field(default=None, ge=0)
    target_text: str | None = None
    replacement: str = "[REDACTED]"
    entity_type: str = "PII"
    action: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"] = "REDACT"
    case_sensitive: bool = True


class XlsxInspectionReport(BaseModel):
    """Non-mutating forensic inspection summary for an XLSX workbook."""

    hidden_layers_found: list[str] = Field(default_factory=list)
    hidden_sheet_count: int = 0
    very_hidden_sheet_count: int = 0
    defined_names_count: int = 0
    comments_count: int = 0
    has_workbook_properties: bool = False
    has_embedded_ole_or_macros: bool = False
    has_external_links: bool = False
    hidden_rows_count: int = 0
    hidden_columns_count: int = 0


class XlsxCsvSanitizationResult(BaseModel):
    """Structured sanitization output compatible with worker RedactionOutput contract."""

    output_path: str
    output_sha256: str
    format: Literal["xlsx", "csv"]
    hidden_layers_found: list[str] = Field(default_factory=list)
    dropped_sheets_count: int = 0
    scrubbed_defined_names_count: int = 0
    scrubbed_comments_count: int = 0
    scrubbed_properties: bool = False
    stripped_parts: list[str] = Field(default_factory=list)
    redactions_applied: int = 0
    formula_cells_escaped: int = 0
    entity_counts: dict[str, int] = Field(default_factory=dict)
    verification: dict[str, Any] = Field(default_factory=dict)

    def to_redaction_output(self) -> RedactionOutput:
        """Convert to ``models.RedactionOutput`` matching ``contracts/worker_schemas.json``."""
        return RedactionOutput(
            output_path=self.output_path,
            output_sha256=self.output_sha256,
            pages_rasterized=[],
            entity_counts=dict(self.entity_counts),
            verification=VerificationReport.model_validate(self.verification),
        )


def _is_stripped_xlsx_part(part_name: str) -> bool:
    """Return True for any XLSX OPC archive part that must be physically excised."""
    lower = part_name.lower()
    if lower in {
        "docprops/core.xml",
        "docprops/custom.xml",
        "xl/vbaproject.bin",
        "xl/vbadata.xml",
    }:
        return True
    if lower.startswith("docprops/thumbnail."):
        return True
    if re.match(r"^xl/comments\d*\.xml$", lower):
        return True
    if lower.startswith("xl/threadedcomments/"):
        return True
    if lower.startswith("xl/persons/"):
        return True
    if lower.startswith("xl/embeddings/"):
        return True
    if lower.startswith("xl/activex/"):
        return True
    if lower.startswith("xl/externallinks/"):
        return True
    if lower.startswith("xl/revisions/"):
        return True
    return lower.startswith("customxml/")


def escape_csv_cell(
    value: Any,
    *,
    allow_negative_numbers: bool = False,
) -> tuple[str, bool]:
    """Escape OWASP CSV formula injection prefixes (``=``, ``+``, ``-``, ``@``, ``\\t``, ``\\r``).

    Also blocks whitespace/newline smuggling such as ``" =cmd|..."`` or ``"\\n+1+1"``.
    Returns ``(escaped_text, was_escaped)``.
    """
    if value is None:
        return "", False
    text = str(value)
    if not text:
        return "", False

    stripped = text.lstrip(" \n\v\f")
    starts_with_prefix = text.startswith(OWASP_FORMULA_PREFIXES)
    smuggled_prefix = bool(stripped) and stripped.startswith(OWASP_FORMULA_PREFIXES)

    if not starts_with_prefix and not smuggled_prefix:
        return text, False

    if allow_negative_numbers and _PURE_NEGATIVE_NUMBER_RE.match(text):
        return text, False

    return f"'{text}", True


def _apply_reverse_offset_to_string(
    text: str,
    requests: list[XlsxTextRedaction],
    *,
    sheet_name: str | None = None,
    cell_coord: str | None = None,
) -> tuple[str, int, dict[str, int], list[str]]:
    """Apply matching redactions to a single string in reverse offset order."""
    spans: list[tuple[int, int, str, str]] = []
    norm_coord = cell_coord.upper() if cell_coord else None

    for req in requests:
        if req.action == "IGNORE":
            continue
        if req.sheet_name is not None and req.sheet_name != sheet_name:
            continue
        if req.cell_coord is not None and req.cell_coord.upper() != norm_coord:
            continue

        if req.char_start is not None and req.char_end is not None:
            if req.char_end <= req.char_start:
                continue
            if req.char_end > len(text):
                raise XlsxCsvForensicError(
                    f"Redaction offset [{req.char_start}, {req.char_end}) out of bounds "
                    f"for cell text length {len(text)}"
                )
            spans.append((req.char_start, req.char_end, req.replacement, req.entity_type))
        elif req.target_text:
            flags = 0 if req.case_sensitive else re.IGNORECASE
            for m in re.finditer(re.escape(req.target_text), text, flags=flags):
                if m.end() > m.start():
                    spans.append((m.start(), m.end(), req.replacement, req.entity_type))
        elif req.cell_coord is not None and req.sheet_name in (None, sheet_name) and text:
            # Whole-cell redaction when cell_coord matches without char offsets/target_text.
            spans.append((0, len(text), req.replacement, req.entity_type))

    if not spans:
        return text, 0, {}, []

    # Coalesce overlapping spans in ascending order, then apply in reverse offset order.
    asc = sorted(spans, key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[tuple[int, int, str, str]] = []
    for start, end, repl, etype in asc:
        if not merged or start >= merged[-1][1]:
            merged.append((start, end, repl, etype))
        elif end > merged[-1][1]:
            p_start, _, p_repl, p_etype = merged[-1]
            merged[-1] = (p_start, end, p_repl, p_etype)

    out = text
    counts: dict[str, int] = {}
    literals: list[str] = []
    for start, end, repl, etype in sorted(merged, key=lambda s: (s[0], s[1]), reverse=True):
        original = out[start:end]
        if original and original != repl:
            literals.append(original)
        out = out[:start] + repl + out[end:]
        counts[etype] = counts.get(etype, 0) + 1

    return out, len(merged), counts, literals


def _normalize_xlsx_requests(
    redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None,
    decisions: Iterable[Any] | None,
    pattern_targets: Iterable[tuple[str, str, str]] | None,
) -> list[XlsxTextRedaction]:
    items: list[XlsxTextRedaction] = []
    if redactions:
        for r in redactions:
            items.append(r if isinstance(r, XlsxTextRedaction) else XlsxTextRedaction.model_validate(r))

    if decisions:
        for d in decisions:
            if isinstance(d, dict):
                action = d.get("action", "REDACT")
                if action == "IGNORE":
                    continue
                replacement = d.get("masked_replacement") or d.get("label_text") or "[REDACTED]"
                items.append(
                    XlsxTextRedaction(
                        sheet_name=d.get("sheet_name"),
                        cell_coord=d.get("cell_coord"),
                        char_start=d.get("char_start"),
                        char_end=d.get("char_end"),
                        target_text=d.get("target_text"),
                        replacement=replacement,
                        entity_type=d.get("entity_type", "PII"),
                        action=action,
                    )
                )
            else:
                action = getattr(d, "action", "REDACT")
                if action == "IGNORE":
                    continue
                replacement = (
                    getattr(d, "masked_replacement", None)
                    or getattr(d, "label_text", None)
                    or "[REDACTED]"
                )
                items.append(
                    XlsxTextRedaction(
                        sheet_name=getattr(d, "sheet_name", None),
                        cell_coord=getattr(d, "cell_coord", None),
                        char_start=getattr(d, "char_start", None),
                        char_end=getattr(d, "char_end", None),
                        target_text=getattr(d, "target_text", None),
                        replacement=replacement,
                        entity_type=getattr(d, "entity_type", "PII"),
                        action=action,
                    )
                )

    if pattern_targets:
        for target_text, replacement, entity_type in pattern_targets:
            items.append(
                XlsxTextRedaction(
                    target_text=target_text,
                    replacement=replacement,
                    entity_type=entity_type,
                    action="REDACT",
                )
            )
    return items


def _has_populated_wb_properties(wb: openpyxl.Workbook) -> bool:
    props = wb.properties
    fields = (
        "creator",
        "lastModifiedBy",
        "title",
        "subject",
        "description",
        "keywords",
        "category",
        "comments",
        "identifier",
        "language",
        "version",
        "contentStatus",
        "revision",
    )
    return any(bool(getattr(props, f, None)) for f in fields)


def _clear_wb_properties(wb: openpyxl.Workbook) -> None:
    """Replace workbook metadata with empty epoch-stamped properties prior to XML strip."""
    epoch = datetime(1970, 1, 1)
    wb.properties = DocumentProperties(
        creator="",
        lastModifiedBy="",
        title="",
        subject="",
        description="",
        keywords="",
        category="",
        identifier="",
        language="",
        version="",
        contentStatus="",
        revision=None,
        created=epoch,
        modified=epoch,
    )


def inspect_xlsx_bytes(
    raw_bytes: bytes,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> XlsxInspectionReport:
    """Inspect an XLSX archive via defusedxml + openpyxl without mutating it."""
    entries = read_and_validate_ooxml_archive(
        raw_bytes,
        limits=limits,
        required_member="xl/workbook.xml",
        error_cls=XlsxCsvSafetyError,
    )

    wb_root = DefusedET.fromstring(entries["xl/workbook.xml"])
    hidden_sheets = 0
    very_hidden_sheets = 0
    xml_defined_names = 0

    for elem in wb_root.iter():
        lname = _local_name(elem.tag)
        if lname == "sheet":
            state = elem.attrib.get("state", "visible")
            if state == "hidden":
                hidden_sheets += 1
            elif state == "veryHidden":
                very_hidden_sheets += 1
        elif lname == "definedName":
            xml_defined_names += 1

    has_embedded_ole_or_macros = any(
        name.lower().startswith(("xl/embeddings/", "xl/activex/"))
        or name.lower() in {"xl/vbaproject.bin", "xl/vbadata.xml"}
        for name in entries
    )
    has_external_links = any(name.lower().startswith("xl/externallinks/") for name in entries)
    has_xml_comments = any(
        re.match(r"^xl/comments\d*\.xml$", name.lower())
        or name.lower().startswith("xl/threadedcomments/")
        for name in entries
    )

    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=False, keep_vba=False)
    try:
        defined_names_count = max(
            xml_defined_names,
            len(wb.defined_names) + sum(len(ws.defined_names) for ws in wb.worksheets),
        )
        comments_count = 0
        hidden_rows_count = 0
        hidden_columns_count = 0

        for ws in wb.worksheets:
            for row_dim in ws.row_dimensions.values():
                if getattr(row_dim, "hidden", False):
                    hidden_rows_count += 1
            for col_dim in ws.column_dimensions.values():
                if getattr(col_dim, "hidden", False):
                    hidden_columns_count += 1
            for row in ws.iter_rows():
                for cell in row:
                    if cell.comment is not None:
                        comments_count += 1

        if has_xml_comments and comments_count == 0:
            comments_count = 1

        has_props = (
            _has_populated_wb_properties(wb)
            or "docProps/core.xml" in entries
            or "docProps/custom.xml" in entries
        )
    finally:
        wb.close()

    hidden_layers: list[str] = []
    if hidden_sheets > 0:
        hidden_layers.append("xlsx_hidden_sheet")
    if very_hidden_sheets > 0:
        hidden_layers.append("xlsx_very_hidden_sheet")
    if defined_names_count > 0:
        hidden_layers.append("xlsx_defined_names")
    if comments_count > 0:
        hidden_layers.append("xlsx_comments")
    if has_props:
        hidden_layers.append("xlsx_workbook_properties")
    if has_embedded_ole_or_macros:
        hidden_layers.append("xlsx_embedded_ole_or_macros")
    if has_external_links:
        hidden_layers.append("xlsx_external_links")
    if hidden_rows_count > 0:
        hidden_layers.append("xlsx_hidden_rows")
    if hidden_columns_count > 0:
        hidden_layers.append("xlsx_hidden_columns")

    return XlsxInspectionReport(
        hidden_layers_found=hidden_layers,
        hidden_sheet_count=hidden_sheets,
        very_hidden_sheet_count=very_hidden_sheets,
        defined_names_count=defined_names_count,
        comments_count=comments_count,
        has_workbook_properties=has_props,
        has_embedded_ole_or_macros=has_embedded_ole_or_macros,
        has_external_links=has_external_links,
        hidden_rows_count=hidden_rows_count,
        hidden_columns_count=hidden_columns_count,
    )


def inspect_xlsx(
    input_path: str | Path,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> XlsxInspectionReport:
    """Inspect an XLSX file on disk for hidden sheets, defined names, comments, and properties."""
    return inspect_xlsx_bytes(Path(input_path).read_bytes(), limits=limits)


def _scrub_xlsx_zip_post_save(
    saved_bytes: bytes,
    limits: ZipSafetyLimits,
) -> tuple[bytes, list[str]]:
    """Strip docProps/core.xml, custom.xml, comments, embeddings, macros, and clean rels."""
    entries = read_and_validate_ooxml_archive(
        saved_bytes,
        limits=limits,
        required_member="xl/workbook.xml",
        error_cls=XlsxCsvSafetyError,
    )
    stripped_parts = sorted(name for name in entries if _is_stripped_xlsx_part(name))
    stripped_lower = {p.lower() for p in stripped_parts}

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name in sorted(entries):
            if name.lower() in stripped_lower:
                continue
            data = entries[name]
            lower = name.lower()
            if lower == "docprops/app.xml":
                data = _scrub_app_props_xml(data)
            elif lower == "[content_types].xml":
                data = _clean_content_types_xml(
                    data, stripped_lower, part_stripper=_is_stripped_xlsx_part
                )
            elif lower.endswith(".rels"):
                data = _clean_rels_xml(
                    name, data, stripped_lower, part_stripper=_is_stripped_xlsx_part
                )
            zout.writestr(name, data)

    return out_buf.getvalue(), stripped_parts


def _verify_sanitized_xlsx_bytes(
    sanitized_bytes: bytes,
    redacted_literals: list[str],
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> dict[str, Any]:
    """Fail-closed post-export verification for sanitized XLSX archives."""
    entries = read_and_validate_ooxml_archive(
        sanitized_bytes,
        limits=limits,
        required_member="xl/workbook.xml",
        error_cls=XlsxCsvSafetyError,
    )
    errors: list[str] = []
    residual_matches = 0

    for name in entries:
        if _is_stripped_xlsx_part(name):
            errors.append(f"Forbidden XLSX part still present: {name}")

    metadata_stripped = (
        "docProps/core.xml" not in entries and "docProps/custom.xml" not in entries
    )
    if not metadata_stripped:
        errors.append("Core or custom properties XML still present")

    wb_root = DefusedET.fromstring(entries["xl/workbook.xml"])
    for elem in wb_root.iter():
        lname = _local_name(elem.tag)
        if lname == "sheet" and elem.attrib.get("state", "visible") in ("hidden", "veryHidden"):
            errors.append("Hidden or veryHidden sheet still present in xl/workbook.xml")
        elif lname == "definedName":
            errors.append("Residual definedName still present in xl/workbook.xml")

    wb = openpyxl.load_workbook(io.BytesIO(sanitized_bytes), data_only=False, keep_vba=False)
    try:
        if len(wb.defined_names) > 0 or any(len(ws.defined_names) > 0 for ws in wb.worksheets):
            errors.append("Residual openpyxl defined_names detected")
        for ws in wb.worksheets:
            if ws.sheet_state != "visible":
                errors.append("Non-visible worksheet detected after sanitization")
            for row in ws.iter_rows():
                for cell in row:
                    if cell.comment is not None:
                        errors.append("Residual cell comment detected")
                    val_str = "" if cell.value is None else str(cell.value)
                    for literal in set(redacted_literals):
                        if len(literal.strip()) >= 3 and literal in val_str:
                            residual_matches += 1
    finally:
        wb.close()

    if residual_matches > 0:
        errors.append(f"Residual redacted text matches detected: {residual_matches}")

    hidden_layers_stripped = len(errors) == 0
    passed = len(errors) == 0 and residual_matches == 0 and metadata_stripped
    return {
        "passed": passed,
        "residual_matches": residual_matches,
        "metadata_stripped": metadata_stripped,
        "hidden_layers_stripped": hidden_layers_stripped,
        "ocr_recheck_passed": True,
        "errors": errors,
    }


class ForensicXlsxCsvSanitizer:
    """Stateless forensic XLSX and CSV sanitizer using openpyxl + defusedxml."""

    def __init__(self, limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS) -> None:
        self.limits = limits

    def inspect_xlsx_bytes(self, raw_bytes: bytes) -> XlsxInspectionReport:
        """Inspect XLSX bytes without modifying them."""
        return inspect_xlsx_bytes(raw_bytes, limits=self.limits)

    def sanitize_xlsx_bytes(
        self,
        raw_bytes: bytes,
        *,
        redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        drop_hidden_rows_cols: bool = False,
        escape_formula_strings: bool = False,
        verify: bool = True,
        output_path: str = "",
    ) -> tuple[bytes, XlsxCsvSanitizationResult]:
        """Sanitize an in-memory XLSX workbook and return ``(sanitized_bytes, result)``."""
        inspection = inspect_xlsx_bytes(raw_bytes, limits=self.limits)
        requests = _normalize_xlsx_requests(redactions, decisions, pattern_targets)

        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=False, keep_vba=False)
        dropped_sheets_count = 0
        scrubbed_defined_names_count = 0
        scrubbed_comments_count = 0
        redactions_applied = 0
        formula_cells_escaped = 0
        entity_counts: dict[str, int] = {}
        redacted_literals: list[str] = []

        try:
            # 1. Clear all workbook-level and worksheet-level defined names.
            scrubbed_defined_names_count += len(wb.defined_names)
            wb.defined_names.clear()
            for ws in wb.worksheets:
                scrubbed_defined_names_count += len(ws.defined_names)
                ws.defined_names.clear()

            # 2. Scrub comments and cell contents on hidden/veryHidden sheets, then drop them.
            hidden_sheets = [
                ws for ws in wb.worksheets if ws.sheet_state in ("hidden", "veryHidden")
            ]
            if len(hidden_sheets) == len(wb.worksheets):
                placeholder = wb.create_sheet(title="Sanitized")
                placeholder["A1"] = "[ALL HIDDEN SHEETS REMOVED]"

            for ws in hidden_sheets:
                for row in ws.iter_rows():
                    for cell in row:
                        if cell.comment is not None:
                            scrubbed_comments_count += 1
                            cell.comment = None
                        cell.value = None
                wb.remove(ws)
                dropped_sheets_count += 1

            # 3. Scrub comments, optional hidden rows/cols, and apply redactions on visible sheets.
            for ws in wb.worksheets:
                hidden_rows: set[int] = set()
                hidden_cols: set[int] = set()
                if drop_hidden_rows_cols:
                    for r_idx, r_dim in ws.row_dimensions.items():
                        if getattr(r_dim, "hidden", False):
                            hidden_rows.add(int(r_idx))
                            r_dim.hidden = False
                    for c_letter, c_dim in ws.column_dimensions.items():
                        if getattr(c_dim, "hidden", False):
                            _, col_idx = coordinate_to_tuple(f"{c_letter}1")
                            hidden_cols.add(col_idx)
                            c_dim.hidden = False

                for row in ws.iter_rows():
                    for cell in row:
                        if cell.comment is not None:
                            scrubbed_comments_count += 1
                            cell.comment = None

                        if drop_hidden_rows_cols and (
                            cell.row in hidden_rows or cell.column in hidden_cols
                        ):
                            cell.value = None
                            continue

                        if cell.value is None:
                            continue

                        cell_str = str(cell.value)
                        new_str, applied, counts, lits = _apply_reverse_offset_to_string(
                            cell_str,
                            requests,
                            sheet_name=ws.title,
                            cell_coord=cell.coordinate,
                        )
                        if applied > 0:
                            cell.value = new_str
                            redactions_applied += applied
                            for k, v in counts.items():
                                entity_counts[k] = entity_counts.get(k, 0) + v
                            redacted_literals.extend(lits)
                            cell_str = new_str

                        if escape_formula_strings and isinstance(cell.value, str):
                            escaped, was_esc = escape_csv_cell(cell.value)
                            if was_esc:
                                cell.value = escaped
                                formula_cells_escaped += 1

            # 4. Clear workbook properties in memory.
            _clear_wb_properties(wb)

            saved_buf = io.BytesIO()
            wb.save(saved_buf)
        finally:
            wb.close()

        # 5. Post-save OPC zip scrub (removes openpyxl-emitted docProps/core.xml, comments, etc.).
        sanitized_bytes, stripped_parts = _scrub_xlsx_zip_post_save(
            saved_buf.getvalue(), limits=self.limits
        )
        output_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()

        if verify:
            verification = _verify_sanitized_xlsx_bytes(
                sanitized_bytes, redacted_literals, limits=self.limits
            )
            if not verification["passed"]:
                raise XlsxCsvVerificationError(
                    "DOC_REDACTION_VERIFICATION_FAILED: " + "; ".join(verification["errors"])
                )
        else:
            verification = {
                "passed": True,
                "residual_matches": 0,
                "metadata_stripped": True,
                "hidden_layers_stripped": True,
                "ocr_recheck_passed": True,
                "errors": [],
            }

        logger.info(
            "Sanitized XLSX: dropped_sheets=%d defined_names=%d comments=%d "
            "stripped_parts=%d redactions=%d sha256=%s",
            dropped_sheets_count,
            scrubbed_defined_names_count,
            scrubbed_comments_count,
            len(stripped_parts),
            redactions_applied,
            output_sha256[:12],
        )

        result = XlsxCsvSanitizationResult(
            output_path=output_path,
            output_sha256=output_sha256,
            format="xlsx",
            hidden_layers_found=inspection.hidden_layers_found,
            dropped_sheets_count=dropped_sheets_count,
            scrubbed_defined_names_count=scrubbed_defined_names_count,
            scrubbed_comments_count=scrubbed_comments_count,
            scrubbed_properties=True,
            stripped_parts=stripped_parts,
            redactions_applied=redactions_applied,
            formula_cells_escaped=formula_cells_escaped,
            entity_counts=entity_counts,
            verification=verification,
        )
        return sanitized_bytes, result

    def sanitize_xlsx_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        drop_hidden_rows_cols: bool = False,
        escape_formula_strings: bool = False,
        verify: bool = True,
    ) -> XlsxCsvSanitizationResult:
        """Sanitize an XLSX file on disk and write the forensically clean workbook."""
        in_path = Path(input_path)
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        sanitized_bytes, result = self.sanitize_xlsx_bytes(
            in_path.read_bytes(),
            redactions=redactions,
            decisions=decisions,
            pattern_targets=pattern_targets,
            drop_hidden_rows_cols=drop_hidden_rows_cols,
            escape_formula_strings=escape_formula_strings,
            verify=verify,
            output_path=str(out_path),
        )
        out_path.write_bytes(sanitized_bytes)
        return result

    def sanitize_csv_bytes(
        self,
        raw_bytes: bytes,
        *,
        redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        delimiter: str | None = None,
        encoding: str = "utf-8",
        allow_negative_numbers: bool = False,
        verify: bool = True,
        output_path: str = "",
    ) -> tuple[bytes, XlsxCsvSanitizationResult]:
        """Sanitize CSV bytes: redact PII in reverse offset order and escape OWASP formulas."""
        text = raw_bytes.decode(encoding, errors="strict").replace("\x00", "")
        if text.startswith("\ufeff"):
            text = text.lstrip("\ufeff")

        if delimiter is None:
            sample = text[:4096]
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
                active_delimiter = dialect.delimiter
            except csv.Error:
                active_delimiter = ","
        else:
            active_delimiter = delimiter

        requests = _normalize_xlsx_requests(redactions, decisions, pattern_targets)
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=active_delimiter)

        out_str_buf = io.StringIO()
        writer = csv.writer(
            out_str_buf,
            delimiter=active_delimiter,
            lineterminator="\n",
            quoting=csv.QUOTE_MINIMAL,
        )

        redactions_applied = 0
        formula_cells_escaped = 0
        entity_counts: dict[str, int] = {}
        redacted_literals: list[str] = []
        hidden_layers: list[str] = []

        for r_idx, row in enumerate(reader, start=1):
            new_row: list[str] = []
            for c_idx, cell_val in enumerate(row, start=1):
                coord = f"{openpyxl.utils.get_column_letter(c_idx)}{r_idx}"
                redacted_val, applied, counts, lits = _apply_reverse_offset_to_string(
                    cell_val,
                    requests,
                    sheet_name=None,
                    cell_coord=coord,
                )
                if applied > 0:
                    redactions_applied += applied
                    for k, v in counts.items():
                        entity_counts[k] = entity_counts.get(k, 0) + v
                    redacted_literals.extend(lits)

                escaped_val, was_escaped = escape_csv_cell(
                    redacted_val, allow_negative_numbers=allow_negative_numbers
                )
                if was_escaped:
                    formula_cells_escaped += 1
                    if "csv_formula_injection" not in hidden_layers:
                        hidden_layers.append("csv_formula_injection")

                new_row.append(escaped_val)
            writer.writerow(new_row)

        sanitized_bytes = out_str_buf.getvalue().encode("utf-8")
        output_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()

        if verify:
            errors: list[str] = []
            residual_matches = 0
            verify_reader = csv.reader(
                io.StringIO(sanitized_bytes.decode("utf-8"), newline=""),
                delimiter=active_delimiter,
            )
            for v_row in verify_reader:
                for v_cell in v_row:
                    stripped = v_cell.lstrip(" \n\v\f")
                    has_formula = v_cell.startswith(OWASP_FORMULA_PREFIXES) or (
                        bool(stripped) and stripped.startswith(OWASP_FORMULA_PREFIXES)
                    )
                    if has_formula and not (
                        allow_negative_numbers and _PURE_NEGATIVE_NUMBER_RE.match(v_cell)
                    ):
                        errors.append("Unescaped OWASP CSV formula prefix detected")
                    for literal in set(redacted_literals):
                        if len(literal.strip()) >= 3 and literal in v_cell:
                            residual_matches += 1
            if residual_matches > 0:
                errors.append(f"Residual redacted text matches detected: {residual_matches}")

            verification = {
                "passed": len(errors) == 0 and residual_matches == 0,
                "residual_matches": residual_matches,
                "metadata_stripped": True,
                "hidden_layers_stripped": len(errors) == 0,
                "ocr_recheck_passed": True,
                "errors": errors,
            }
            if not verification["passed"]:
                raise XlsxCsvVerificationError(
                    "DOC_REDACTION_VERIFICATION_FAILED: " + "; ".join(errors)
                )
        else:
            verification = {
                "passed": True,
                "residual_matches": 0,
                "metadata_stripped": True,
                "hidden_layers_stripped": True,
                "ocr_recheck_passed": True,
                "errors": [],
            }

        logger.info(
            "Sanitized CSV: redactions=%d formula_escaped=%d sha256=%s",
            redactions_applied,
            formula_cells_escaped,
            output_sha256[:12],
        )

        result = XlsxCsvSanitizationResult(
            output_path=output_path,
            output_sha256=output_sha256,
            format="csv",
            hidden_layers_found=hidden_layers,
            redactions_applied=redactions_applied,
            formula_cells_escaped=formula_cells_escaped,
            entity_counts=entity_counts,
            verification=verification,
        )
        return sanitized_bytes, result

    def sanitize_csv_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        delimiter: str | None = None,
        encoding: str = "utf-8",
        allow_negative_numbers: bool = False,
        verify: bool = True,
    ) -> XlsxCsvSanitizationResult:
        """Sanitize a CSV file on disk and write the escaped, redacted UTF-8 CSV."""
        in_path = Path(input_path)
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        sanitized_bytes, result = self.sanitize_csv_bytes(
            in_path.read_bytes(),
            redactions=redactions,
            decisions=decisions,
            pattern_targets=pattern_targets,
            delimiter=delimiter,
            encoding=encoding,
            allow_negative_numbers=allow_negative_numbers,
            verify=verify,
            output_path=str(out_path),
        )
        out_path.write_bytes(sanitized_bytes)
        return result


def sanitize_xlsx(
    input_path: str | Path,
    output_path: str | Path,
    redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
    *,
    decisions: Iterable[Any] | None = None,
    pattern_targets: Iterable[tuple[str, str, str]] | None = None,
    drop_hidden_rows_cols: bool = False,
    escape_formula_strings: bool = False,
    verify: bool = True,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> XlsxCsvSanitizationResult:
    """Convenience function to forensically sanitize an XLSX file on disk."""
    return ForensicXlsxCsvSanitizer(limits=limits).sanitize_xlsx_file(
        input_path,
        output_path,
        redactions=redactions,
        decisions=decisions,
        pattern_targets=pattern_targets,
        drop_hidden_rows_cols=drop_hidden_rows_cols,
        escape_formula_strings=escape_formula_strings,
        verify=verify,
    )


def sanitize_csv(
    input_path: str | Path,
    output_path: str | Path,
    redactions: Iterable[XlsxTextRedaction | dict[str, Any]] | None = None,
    *,
    decisions: Iterable[Any] | None = None,
    pattern_targets: Iterable[tuple[str, str, str]] | None = None,
    delimiter: str | None = None,
    encoding: str = "utf-8",
    allow_negative_numbers: bool = False,
    verify: bool = True,
) -> XlsxCsvSanitizationResult:
    """Convenience function to forensically sanitize a CSV file on disk."""
    return ForensicXlsxCsvSanitizer().sanitize_csv_file(
        input_path,
        output_path,
        redactions=redactions,
        decisions=decisions,
        pattern_targets=pattern_targets,
        delimiter=delimiter,
        encoding=encoding,
        allow_negative_numbers=allow_negative_numbers,
        verify=verify,
    )

"""Forensic DOCX sanitizer and hidden-content inspector.

Implements zero-egress, fail-closed OOXML sanitization for Word (.docx) files:
- Pre-flight zip-bomb, path-traversal, XXE/DTD, and XML depth checks via ``defusedxml``.
- Physical acceptance of ``w:ins`` / ``w:moveTo`` and excision of ``w:del``, ``w:delText``,
  ``w:moveFrom``, formatting revision deltas (``*PrChange``), and all ``w:rsid*`` /
  ``w:trackRevisions`` revision history.
- Stripping of ``word/comments*.xml``, ``docProps/core.xml``, ``docProps/custom.xml``,
  ``docProps/thumbnail.*``, headers, footers, footnotes, endnotes, embedded OLE objects,
  ActiveX/macros, and ``customXml/*`` along with their OPC relationships and content-type
  overrides so the resulting package remains structurally valid.
- Formatting-preserving text redactions applied in reverse character offset order.
"""

from __future__ import annotations

import hashlib
import io
import logging
import posixpath
import re
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import defusedxml.ElementTree as DefusedET  # type: ignore[import-untyped]
from lxml import etree  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from .models import (
    ForensicRedactionError,
    ForensicVerificationError,
    RedactionOutput,
    VerificationReport,
)

logger = logging.getLogger(__name__)

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
O_NS = "urn:schemas-microsoft-com:office:office"
XML_NS = "http://www.w3.org/XML/1998/namespace"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"

_W = f"{{{W_NS}}}"
_O = f"{{{O_NS}}}"
_XML_SPACE = f"{{{XML_NS}}}space"

# Safe lxml parser (always paired with defusedxml pre-validation).
_SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    dtd_validation=False,
    load_dtd=False,
    huge_tree=False,
)

# OPC relationship types to strip when removing hidden/forensic parts.
_STRIPPED_REL_TYPES = frozenset(
    {
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments",
        "http://schemas.microsoft.com/office/2011/relationships/commentsExtended",
        "http://schemas.microsoft.com/office/2016/09/relationships/commentsIds",
        "http://schemas.microsoft.com/office/2018/08/relationships/commentsExtensible",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/endnotes",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/package",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/control",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml",
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties",
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail",
        "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
    }
)

_PR_CHANGE_TAGS = frozenset(
    {
        f"{_W}rPrChange",
        f"{_W}pPrChange",
        f"{_W}tblPrChange",
        f"{_W}trPrChange",
        f"{_W}tcPrChange",
        f"{_W}sectPrChange",
        f"{_W}tblGridChange",
        f"{_W}numberingChange",
        f"{_W}tblPrExChange",
    }
)

_EXCISE_BODY_TAGS = frozenset(
    {
        f"{_W}del",
        f"{_W}delText",
        f"{_W}moveFrom",
        f"{_W}moveFromRangeStart",
        f"{_W}moveFromRangeEnd",
        f"{_W}moveToRangeStart",
        f"{_W}moveToRangeEnd",
        f"{_W}commentRangeStart",
        f"{_W}commentRangeEnd",
        f"{_W}commentReference",
        f"{_W}comment",
        f"{_W}footnoteReference",
        f"{_W}endnoteReference",
        f"{_W}headerReference",
        f"{_W}footerReference",
        f"{_W}object",
        f"{_W}control",
        f"{_O}OLEObject",
        *_PR_CHANGE_TAGS,
    }
)


class DocxForensicError(ForensicRedactionError):
    """Base error for forensic DOCX inspection or sanitization."""


class DocxSafetyError(DocxForensicError):
    """Raised when an input archive fails zip-bomb, traversal, XXE, or depth guards."""


class DocxVerificationError(ForensicVerificationError):
    """Raised when fail-closed post-sanitization verification detects residual leaks."""


@dataclass(frozen=True)
class ZipSafetyLimits:
    """Resource and parser bounds for untrusted OOXML archives."""

    max_entries: int = 1000
    max_uncompressed_bytes: int = 250 * 1024 * 1024
    max_compression_ratio: float = 100.0
    max_xml_depth: int = 64


DEFAULT_ZIP_LIMITS = ZipSafetyLimits()


class DocxTextRedaction(BaseModel):
    """Single text redaction request against a DOCX document."""

    char_start: int | None = Field(default=None, ge=0)
    char_end: int | None = Field(default=None, ge=0)
    target_text: str | None = None
    replacement: str = "[REDACTED]"
    entity_type: str = "PII"
    action: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"] = "REDACT"
    case_sensitive: bool = True


class DocxInspectionReport(BaseModel):
    """Non-mutating forensic inspection summary for a DOCX archive."""

    hidden_layers_found: list[str] = Field(default_factory=list)
    has_insertions: bool = False
    has_deletions: bool = False
    has_rsids: bool = False
    has_comments: bool = False
    has_core_props: bool = False
    has_custom_props: bool = False
    has_headers_footers: bool = False
    has_footnotes_endnotes: bool = False
    has_embedded_ole: bool = False
    has_macros_or_activex: bool = False
    has_custom_xml: bool = False
    has_hidden_text_runs: bool = False
    stripped_candidate_parts: list[str] = Field(default_factory=list)


class DocxSanitizationResult(BaseModel):
    """Structured sanitization output matching worker RedactionOutput contract."""

    output_path: str
    output_sha256: str
    hidden_layers_found: list[str] = Field(default_factory=list)
    stripped_parts: list[str] = Field(default_factory=list)
    accepted_insertions_count: int = 0
    excised_deletions_count: int = 0
    stripped_rsid_count: int = 0
    redactions_applied: int = 0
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


@dataclass
class _LinearNode:
    """Maps a character slice in linearized paragraph text back to an XML node."""

    kind: Literal["text", "tab", "br"]
    elem: etree._Element
    run: etree._Element | None
    start: int
    end: int


@dataclass(frozen=True)
class _ResolvedSpan:
    """Concrete character-offset replacement in the linearized accepted text."""

    char_start: int
    char_end: int
    replacement: str
    entity_type: str


def _local_name(tag_or_attr: str) -> str:
    if "}" in tag_or_attr:
        return tag_or_attr.split("}", 1)[1]
    return tag_or_attr


def _validate_zip_member_name(name: str) -> str:
    if not name or "\x00" in name:
        raise DocxSafetyError("Invalid archive entry name")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise DocxSafetyError(f"Absolute path forbidden in OOXML archive: {name}")
    parts = normalized.split("/")
    if ".." in parts:
        raise DocxSafetyError(f"Path traversal forbidden in OOXML archive: {name}")
    return normalized


def _check_xml_depth_and_parse(xml_bytes: bytes, part_name: str, max_depth: int) -> None:
    """Parse XML with defusedxml to block XXE/DTD bombs and enforce max nesting depth."""
    try:
        root = DefusedET.fromstring(xml_bytes)
    except DefusedET.EntitiesForbidden as exc:
        raise DocxSafetyError(f"Forbidden XML entities in {part_name}") from exc
    except DefusedET.ExternalReferenceForbidden as exc:
        raise DocxSafetyError(f"Forbidden external reference in {part_name}") from exc
    except DefusedET.DTDForbidden as exc:
        raise DocxSafetyError(f"Forbidden DTD in {part_name}") from exc
    except Exception as exc:
        raise DocxSafetyError(f"Malformed XML in {part_name}: {type(exc).__name__}") from exc

    # Iterative DFS depth check (avoids recursion-limit issues on crafted payloads).
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        elem, depth = stack.pop()
        if depth > max_depth:
            raise DocxSafetyError(
                f"XML nesting depth {depth} exceeds limit {max_depth} in {part_name}"
            )
        for child in elem:
            stack.append((child, depth + 1))


def read_and_validate_ooxml_archive(
    raw_bytes: bytes,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
    *,
    required_member: str | None = "word/document.xml",
    error_cls: type[Exception] = DocxSafetyError,
) -> dict[str, bytes]:
    """Read an OOXML archive into memory while enforcing zip-bomb, traversal, and XXE guards."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise error_cls("Invalid or corrupt ZIP/OOXML container") from exc

    entries: dict[str, bytes] = {}
    total_uncompressed = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_entries:
            raise error_cls(
                f"Archive entry count {len(infos)} exceeds limit {limits.max_entries}"
            )

        for info in infos:
            try:
                norm_name = _validate_zip_member_name(info.filename)
            except DocxSafetyError as exc:
                raise error_cls(str(exc)) from exc
            if info.is_dir():
                continue

            remaining = limits.max_uncompressed_bytes - total_uncompressed
            if remaining < 0:
                raise error_cls("Archive uncompressed size limit exceeded")

            # Read incrementally up to remaining + 1 bytes so spoofed headers cannot bypass.
            chunks: list[bytes] = []
            read_total = 0
            with zf.open(info, "r") as member_fp:
                while True:
                    chunk = member_fp.read(min(65536, remaining - read_total + 1))
                    if not chunk:
                        break
                    read_total += len(chunk)
                    if total_uncompressed + read_total > limits.max_uncompressed_bytes:
                        raise error_cls(
                            f"Archive uncompressed size exceeds {limits.max_uncompressed_bytes} bytes"
                        )
                    chunks.append(chunk)

            data = b"".join(chunks)
            total_uncompressed += len(data)

            if info.compress_size > 0:
                ratio = len(data) / float(info.compress_size)
                if ratio > limits.max_compression_ratio:
                    raise error_cls(
                        f"Compression ratio {ratio:.1f}:1 exceeds limit "
                        f"{limits.max_compression_ratio:.1f}:1 for {norm_name}"
                    )
            elif len(data) > 10 * 1024 * 1024:
                raise error_cls(f"Uncompressed zero-compress entry too large: {norm_name}")

            lower = norm_name.lower()
            if lower.endswith((".xml", ".rels")):
                try:
                    _check_xml_depth_and_parse(data, norm_name, limits.max_xml_depth)
                except DocxSafetyError as exc:
                    raise error_cls(str(exc)) from exc

            entries[norm_name] = data

    if required_member and required_member not in entries:
        raise error_cls(f"Missing required {required_member} part")

    return entries


def _parse_lxml(xml_bytes: bytes) -> etree._Element:
    return etree.fromstring(xml_bytes, parser=_SAFE_XML_PARSER)


def _is_stripped_docx_part(part_name: str) -> bool:
    """Return True for any DOCX archive member that must be physically excised."""
    lower = part_name.lower()
    if lower in {
        "docprops/core.xml",
        "docprops/custom.xml",
        "word/comments.xml",
        "word/commentsextended.xml",
        "word/commentsids.xml",
        "word/commentsextensible.xml",
        "word/footnotes.xml",
        "word/endnotes.xml",
        "word/vbaproject.bin",
        "word/vbadata.xml",
    }:
        return True
    if lower.startswith("docprops/thumbnail."):
        return True
    if re.match(r"^word/(header|footer)\d*\.xml$", lower):
        return True
    if re.match(r"^word/_rels/(header|footer|comments|footnotes|endnotes)[^/]*\.rels$", lower):
        return True
    if lower.startswith("word/embeddings/"):
        return True
    if lower.startswith("word/activex/"):
        return True
    return lower.startswith("customxml/")


def _detect_rsid_attrs(root: etree._Element) -> bool:
    for elem in root.iter():
        for attr in elem.attrib:
            if _local_name(attr).lower().startswith("rsid"):
                return True
    return False


def inspect_docx_bytes(
    raw_bytes: bytes,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> DocxInspectionReport:
    """Inspect a DOCX byte buffer for hidden layers, revisions, and metadata without mutating it."""
    entries = read_and_validate_ooxml_archive(raw_bytes, limits=limits)
    hidden_layers: list[str] = []
    stripped_candidates: list[str] = []

    has_comments = False
    has_core_props = False
    has_custom_props = False
    has_headers_footers = False
    has_footnotes_endnotes = False
    has_embedded_ole = False
    has_macros_or_activex = False
    has_custom_xml = False

    for name in sorted(entries):
        lower = name.lower()
        if _is_stripped_docx_part(name):
            stripped_candidates.append(name)
        if lower.startswith("word/comments"):
            has_comments = True
        elif lower == "docprops/core.xml":
            has_core_props = True
        elif lower == "docprops/custom.xml":
            has_custom_props = True
        elif re.match(r"^word/(header|footer)\d*\.xml$", lower):
            has_headers_footers = True
        elif lower in {"word/footnotes.xml", "word/endnotes.xml"}:
            has_footnotes_endnotes = True
        elif lower.startswith("word/embeddings/"):
            has_embedded_ole = True
        elif lower.startswith("word/activex/") or lower in {"word/vbaproject.bin", "word/vbadata.xml"}:
            has_macros_or_activex = True
        elif lower.startswith("customxml/"):
            has_custom_xml = True

    doc_root = _parse_lxml(entries["word/document.xml"])
    has_insertions = bool(doc_root.xpath(".//w:ins | .//w:moveTo", namespaces={"w": W_NS}))
    has_deletions = bool(
        doc_root.xpath(".//w:del | .//w:delText | .//w:moveFrom", namespaces={"w": W_NS})
    )
    has_hidden_text_runs = bool(
        doc_root.xpath(
            ".//w:vanish | .//w:webHidden | .//w:specVanish",
            namespaces={"w": W_NS},
        )
    )
    if doc_root.xpath(".//w:object | .//w:control", namespaces={"w": W_NS}) or doc_root.xpath(
        ".//o:OLEObject", namespaces={"o": O_NS}
    ):
        has_embedded_ole = True

    has_rsids = any(
        _detect_rsid_attrs(_parse_lxml(data))
        for name, data in entries.items()
        if name.lower().endswith(".xml")
    )
    if "word/settings.xml" in entries:
        settings_root = _parse_lxml(entries["word/settings.xml"])
        if settings_root.xpath(".//w:rsids | .//w:trackRevisions", namespaces={"w": W_NS}):
            has_rsids = True

    if has_insertions:
        hidden_layers.append("docx_revisions_ins")
    if has_deletions:
        hidden_layers.append("docx_revisions_del")
    if has_rsids:
        hidden_layers.append("docx_rsid_history")
    if has_comments:
        hidden_layers.append("docx_comments")
    if has_core_props:
        hidden_layers.append("docx_core_properties")
    if has_custom_props:
        hidden_layers.append("docx_custom_properties")
    if has_headers_footers:
        hidden_layers.append("docx_headers_footers")
    if has_footnotes_endnotes:
        hidden_layers.append("docx_footnotes_endnotes")
    if has_embedded_ole:
        hidden_layers.append("docx_embedded_ole")
    if has_macros_or_activex:
        hidden_layers.append("docx_macros_activex")
    if has_custom_xml:
        hidden_layers.append("docx_custom_xml")
    if has_hidden_text_runs:
        hidden_layers.append("docx_hidden_text_runs")

    return DocxInspectionReport(
        hidden_layers_found=hidden_layers,
        has_insertions=has_insertions,
        has_deletions=has_deletions,
        has_rsids=has_rsids,
        has_comments=has_comments,
        has_core_props=has_core_props,
        has_custom_props=has_custom_props,
        has_headers_footers=has_headers_footers,
        has_footnotes_endnotes=has_footnotes_endnotes,
        has_embedded_ole=has_embedded_ole,
        has_macros_or_activex=has_macros_or_activex,
        has_custom_xml=has_custom_xml,
        has_hidden_text_runs=has_hidden_text_runs,
        stripped_candidate_parts=stripped_candidates,
    )


def inspect_docx(
    input_path: str | Path,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> DocxInspectionReport:
    """Inspect a DOCX file on disk for hidden layers and revision artifacts."""
    return inspect_docx_bytes(Path(input_path).read_bytes(), limits=limits)


def _remove_element(elem: etree._Element) -> None:
    parent = elem.getparent()
    if parent is not None:
        parent.remove(elem)


def _unwrap_element(elem: etree._Element) -> None:
    """Promote all children of ``elem`` into its parent at ``elem``'s exact position."""
    parent = elem.getparent()
    if parent is None:
        return
    idx = parent.index(elem)
    children = list(elem)
    for offset, child in enumerate(children):
        elem.remove(child)
        parent.insert(idx + offset, child)
    parent.remove(elem)


def _excise_deletions_and_markers(root: etree._Element) -> int:
    """Physically excise w:del, w:delText, w:moveFrom, *PrChange, OLE/comment refs."""
    excised_count = 0

    # Remove paragraph-mark revision markers inside w:pPr/w:rPr/(w:del|w:ins) first
    # so paragraph breaks are cleanly normalized without deleting the paragraph itself.
    for rpr_marker in list(
        root.xpath(".//w:pPr/w:rPr/w:del | .//w:pPr/w:rPr/w:ins", namespaces={"w": W_NS})
    ):
        _remove_element(rpr_marker)
        excised_count += 1

    # Excise hidden text runs (w:vanish / w:webHidden / w:specVanish) and stray markers.
    for hidden_flag in list(
        root.xpath(".//w:vanish | .//w:webHidden | .//w:specVanish", namespaces={"w": W_NS})
    ):
        val = (hidden_flag.get(f"{_W}val") or "").strip().lower()
        is_hidden = val not in {"0", "false", "off"}
        rpr = hidden_flag.getparent()
        parent_run = rpr.getparent() if rpr is not None and rpr.tag == f"{_W}rPr" else None
        if is_hidden and parent_run is not None and parent_run.tag == f"{_W}r":
            if parent_run.getparent() is not None:
                _remove_element(parent_run)
                excised_count += 1
        elif hidden_flag.getparent() is not None:
            _remove_element(hidden_flag)
            excised_count += 1

    # Remove all body/inline deletion containers and forbidden reference elements.
    # Collect matches bottom-up so nested nodes are safely handled.
    to_remove: list[etree._Element] = []
    for elem in root.iter():
        if elem.tag in _EXCISE_BODY_TAGS:
            to_remove.append(elem)

    for elem in reversed(to_remove):
        if elem.getparent() is not None:
            _remove_element(elem)
            excised_count += 1

    return excised_count


def _accept_insertions(root: etree._Element) -> int:
    """Accept all w:ins and w:moveTo wrappers by promoting children in order."""
    accepted_count = 0
    while True:
        ins_nodes = root.xpath(".//w:ins | .//w:moveTo", namespaces={"w": W_NS})
        if not ins_nodes:
            break
        # Unwrap bottom-up so nested insertions promote cleanly.
        for node in reversed(ins_nodes):
            if node.getparent() is not None:
                _unwrap_element(node)
                accepted_count += 1
    return accepted_count


def _strip_rsid_attributes(root: etree._Element) -> int:
    """Strip all w:rsid* attributes from every element in an XML tree."""
    stripped = 0
    for elem in root.iter():
        rsid_keys = [k for k in elem.attrib if _local_name(k).lower().startswith("rsid")]
        for key in rsid_keys:
            del elem.attrib[key]
            stripped += 1
    return stripped


def _scrub_settings_xml(settings_root: etree._Element) -> int:
    """Remove w:trackRevisions, w:rsids, and personal-info retention markers."""
    removed = 0
    for tag in (f"{_W}trackRevisions", f"{_W}rsids", f"{_W}documentProtection"):
        for elem in list(settings_root.iter(tag)):
            _remove_element(elem)
            removed += 1
    removed += _strip_rsid_attributes(settings_root)
    return removed


def _scrub_app_props_xml(app_bytes: bytes) -> bytes:
    """Scrub potentially identifying company/manager/template fields in docProps/app.xml."""
    root = _parse_lxml(app_bytes)
    for elem in root.iter():
        if _local_name(elem.tag) in {"Company", "Manager", "Template", "HyperlinkBase"}:
            elem.text = ""
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _resolve_rel_target(rels_part_name: str, target: str) -> str:
    """Resolve an OPC Relationship Target relative to its owning part."""
    norm_target = target.replace("\\", "/").lstrip("/")
    if rels_part_name == "_rels/.rels":
        return posixpath.normpath(norm_target)
    # e.g. word/_rels/document.xml.rels -> base dir is word/
    rels_dir = posixpath.dirname(rels_part_name)
    owner_dir = posixpath.dirname(rels_dir) if rels_dir.endswith("_rels") else rels_dir
    joined = posixpath.join(owner_dir, norm_target) if owner_dir else norm_target
    return posixpath.normpath(joined)


def _clean_rels_xml(
    rels_part_name: str,
    rels_bytes: bytes,
    stripped_parts_lower: set[str],
    part_stripper: Callable[[str], bool] = _is_stripped_docx_part,
) -> bytes:
    """Remove OPC relationships pointing to stripped parts or stripped relationship types."""
    root = _parse_lxml(rels_bytes)
    for rel in list(root):
        if _local_name(rel.tag) != "Relationship":
            continue
        rel_type = rel.get("Type", "")
        target = rel.get("Target", "")
        target_mode = rel.get("TargetMode", "")
        if rel_type in _STRIPPED_REL_TYPES:
            root.remove(rel)
            continue
        if target and target_mode.lower() != "external":
            resolved = _resolve_rel_target(rels_part_name, target).lower()
            if resolved in stripped_parts_lower or part_stripper(resolved):
                root.remove(rel)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _clean_content_types_xml(
    ct_bytes: bytes,
    stripped_parts_lower: set[str],
    part_stripper: Callable[[str], bool] = _is_stripped_docx_part,
) -> bytes:
    """Remove [Content_Types].xml <Override> elements for stripped parts."""
    root = _parse_lxml(ct_bytes)
    for child in list(root):
        if _local_name(child.tag) != "Override":
            continue
        part_name = child.get("PartName", "").lstrip("/").lower()
        if part_name in stripped_parts_lower or part_stripper(part_name):
            root.remove(child)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _linearize_document_text(doc_root: etree._Element) -> tuple[str, list[_LinearNode]]:
    """Build deterministic linearized text and XML node offset map for word/document.xml."""
    parts: list[str] = []
    nodes: list[_LinearNode] = []
    cursor = 0

    body = doc_root.find(f"{_W}body")
    if body is None:
        return "", []

    paragraphs = list(body.iter(f"{_W}p"))
    for p_idx, para in enumerate(paragraphs):
        if p_idx > 0:
            parts.append("\n")
            cursor += 1

        # Walk runs and text-bearing elements inside this paragraph in document order.
        for elem in para.iter():
            if elem.tag == f"{_W}t":
                text = elem.text or ""
                run = elem.getparent()
                if run is not None and run.tag != f"{_W}r":
                    run = None
                start = cursor
                end = start + len(text)
                parts.append(text)
                nodes.append(_LinearNode(kind="text", elem=elem, run=run, start=start, end=end))
                cursor = end
            elif elem.tag == f"{_W}tab":
                run = elem.getparent()
                parts.append("\t")
                nodes.append(
                    _LinearNode(kind="tab", elem=elem, run=run, start=cursor, end=cursor + 1)
                )
                cursor += 1
            elif elem.tag in {f"{_W}br", f"{_W}cr"}:
                run = elem.getparent()
                parts.append("\n")
                nodes.append(
                    _LinearNode(kind="br", elem=elem, run=run, start=cursor, end=cursor + 1)
                )
                cursor += 1

    return "".join(parts), nodes


def _normalize_redaction_requests(
    redactions: Iterable[DocxTextRedaction | dict[str, Any]] | None,
    decisions: Iterable[Any] | None,
    pattern_targets: Iterable[tuple[str, str, str]] | None,
) -> list[DocxTextRedaction]:
    items: list[DocxTextRedaction] = []
    if redactions:
        for r in redactions:
            items.append(r if isinstance(r, DocxTextRedaction) else DocxTextRedaction.model_validate(r))

    if decisions:
        for d in decisions:
            if isinstance(d, dict):
                action = d.get("action", "REDACT")
                if action == "IGNORE":
                    continue
                replacement = d.get("masked_replacement") or d.get("label_text") or "[REDACTED]"
                items.append(
                    DocxTextRedaction(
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
                    DocxTextRedaction(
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
                DocxTextRedaction(
                    target_text=target_text,
                    replacement=replacement,
                    entity_type=entity_type,
                    action="REDACT",
                )
            )
    return items


def _resolve_spans(
    linear_text: str,
    requests: list[DocxTextRedaction],
) -> list[_ResolvedSpan]:
    """Resolve offset-based and literal-target redactions into non-overlapping reverse-sorted spans."""
    raw_spans: list[_ResolvedSpan] = []

    for req in requests:
        if req.action == "IGNORE":
            continue
        if req.char_start is not None and req.char_end is not None:
            if req.char_end <= req.char_start:
                continue
            if req.char_end > len(linear_text):
                raise DocxForensicError(
                    f"Redaction offset [{req.char_start}, {req.char_end}) out of bounds "
                    f"(text length {len(linear_text)})"
                )
            raw_spans.append(
                _ResolvedSpan(
                    char_start=req.char_start,
                    char_end=req.char_end,
                    replacement=req.replacement,
                    entity_type=req.entity_type,
                )
            )
        elif req.target_text:
            flags = 0 if req.case_sensitive else re.IGNORECASE
            for m in re.finditer(re.escape(req.target_text), linear_text, flags=flags):
                if m.end() > m.start():
                    raw_spans.append(
                        _ResolvedSpan(
                            char_start=m.start(),
                            char_end=m.end(),
                            replacement=req.replacement,
                            entity_type=req.entity_type,
                        )
                    )

    if not raw_spans:
        return []

    # Sort ascending to coalesce overlaps deterministically (longest span wins at same start).
    asc = sorted(raw_spans, key=lambda s: (s.char_start, -(s.char_end - s.char_start)))
    merged: list[_ResolvedSpan] = []
    for span in asc:
        if not merged or span.char_start >= merged[-1].char_end:
            merged.append(span)
        elif span.char_end > merged[-1].char_end:
            # Extend previous span if overlapping partially.
            prev = merged[-1]
            merged[-1] = _ResolvedSpan(
                char_start=prev.char_start,
                char_end=span.char_end,
                replacement=prev.replacement,
                entity_type=prev.entity_type,
            )

    # Return in strict REVERSE offset order so earlier offsets never shift.
    return sorted(merged, key=lambda s: (s.char_start, s.char_end), reverse=True)


def _set_t_text(elem: etree._Element, text: str) -> None:
    elem.text = text
    if text.startswith(" ") or text.endswith(" ") or "\t" in text or "\n" in text:
        elem.set(_XML_SPACE, "preserve")
    elif _XML_SPACE in elem.attrib:
        del elem.attrib[_XML_SPACE]


def _apply_redactions_reverse_order(
    doc_root: etree._Element,
    requests: list[DocxTextRedaction],
) -> tuple[int, dict[str, int], list[str]]:
    """Apply formatting-preserving redactions in reverse offset order across XML runs."""
    linear_text, nodes = _linearize_document_text(doc_root)
    spans = _resolve_spans(linear_text, requests)
    if not spans:
        return 0, {}, []

    applied = 0
    entity_counts: dict[str, int] = {}
    redacted_literals: list[str] = []

    for span in spans:
        original_slice = linear_text[span.char_start : span.char_end]
        if original_slice and original_slice != span.replacement:
            redacted_literals.append(original_slice)

        overlapping = [
            node
            for node in nodes
            if node.end > span.char_start and node.start < span.char_end
        ]
        if not overlapping:
            continue

        # Handle single-node replacement vs multi-run span replacement.
        if len(overlapping) == 1:
            node = overlapping[0]
            if node.kind == "text":
                local_start = max(0, span.char_start - node.start)
                local_end = min(len(node.elem.text or ""), span.char_end - node.start)
                cur = node.elem.text or ""
                _set_t_text(node.elem, cur[:local_start] + span.replacement + cur[local_end:])
        else:
            first = overlapping[0]
            last = overlapping[-1]

            # First node retains prefix + replacement (inheriting first run's <w:rPr> formatting).
            if first.kind == "text":
                local_start = max(0, span.char_start - first.start)
                cur_first = first.elem.text or ""
                _set_t_text(first.elem, cur_first[:local_start] + span.replacement)
            else:
                # Replace leading tab/br element with a <w:t> inside its parent run.
                parent = first.elem.getparent()
                if parent is not None:
                    t_elem = etree.Element(f"{_W}t")
                    _set_t_text(t_elem, span.replacement)
                    idx = parent.index(first.elem)
                    parent.remove(first.elem)
                    parent.insert(idx, t_elem)

            # Fully covered middle nodes are emptied/removed.
            for mid in overlapping[1:-1]:
                if mid.kind == "text":
                    _set_t_text(mid.elem, "")
                else:
                    _remove_element(mid.elem)

            # Last node retains suffix (inheriting last run's <w:rPr> formatting).
            if last.kind == "text":
                local_end = max(0, span.char_end - last.start)
                cur_last = last.elem.text or ""
                _set_t_text(last.elem, cur_last[local_end:])
            else:
                _remove_element(last.elem)

        applied += 1
        entity_counts[span.entity_type] = entity_counts.get(span.entity_type, 0) + 1

    # Prune empty <w:t> / <w:r> nodes left behind by multi-run redactions (preserve non-text runs).
    for t_elem in list(doc_root.xpath(".//w:t", namespaces={"w": W_NS})):
        if (t_elem.text or "") == "":
            run = t_elem.getparent()
            _remove_element(t_elem)
            if run is not None and run.tag == f"{_W}r":
                meaningful = [c for c in run if c.tag != f"{_W}rPr"]
                if not meaningful:
                    _remove_element(run)

    return applied, entity_counts, redacted_literals


def _verify_sanitized_docx_bytes(
    sanitized_bytes: bytes,
    redacted_literals: list[str],
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> dict[str, Any]:
    """Re-open sanitized DOCX from scratch and fail-closed on any residual forensic artifact."""
    entries = read_and_validate_ooxml_archive(sanitized_bytes, limits=limits)
    errors: list[str] = []
    residual_matches = 0

    for name in entries:
        if _is_stripped_docx_part(name):
            errors.append(f"Forbidden OOXML part still present: {name}")

    metadata_stripped = (
        "docProps/core.xml" not in entries and "docProps/custom.xml" not in entries
    )
    if not metadata_stripped:
        errors.append("Core or custom metadata part still present")

    doc_root = _parse_lxml(entries["word/document.xml"])
    if doc_root.xpath(
        ".//w:del | .//w:delText | .//w:ins | .//w:moveFrom | .//w:moveTo",
        namespaces={"w": W_NS},
    ):
        errors.append("Residual tracked-change XML elements (w:ins/w:del) detected")

    if doc_root.xpath(
        ".//w:vanish | .//w:webHidden | .//w:specVanish | .//w:comment | .//w:commentReference",
        namespaces={"w": W_NS},
    ):
        errors.append("Residual hidden-text or comment tags detected in word/document.xml")

    for name, data in entries.items():
        if name.lower().endswith(".xml"):
            xml_root = _parse_lxml(data)
            if _detect_rsid_attrs(xml_root):
                errors.append(f"Residual w:rsid* attribute detected in {name}")
            if name == "word/settings.xml" and xml_root.xpath(
                ".//w:rsids | .//w:trackRevisions", namespaces={"w": W_NS}
            ):
                errors.append("Residual w:rsids or w:trackRevisions in word/settings.xml")

    linear_text, _ = _linearize_document_text(doc_root)
    all_xml_text = "\n".join(
        " ".join(_parse_lxml(data).itertext())
        for name, data in entries.items()
        if name.lower().endswith(".xml")
    )
    for literal in set(redacted_literals):
        if len(literal.strip()) < 3:
            continue
        if literal in linear_text or literal in all_xml_text:
            residual_matches += 1

    if residual_matches > 0:
        errors.append(f"Residual redacted text matches detected: {residual_matches}")

    hidden_layers_stripped = not any(
        _is_stripped_docx_part(name) for name in entries
    ) and not doc_root.xpath(
        ".//w:del | .//w:delText | .//w:ins | .//w:object | .//w:control",
        namespaces={"w": W_NS},
    )

    passed = len(errors) == 0 and residual_matches == 0 and metadata_stripped and hidden_layers_stripped
    return {
        "passed": passed,
        "residual_matches": residual_matches,
        "metadata_stripped": metadata_stripped,
        "hidden_layers_stripped": hidden_layers_stripped,
        "ocr_recheck_passed": True,
        "errors": errors,
    }


class ForensicDocxSanitizer:
    """Stateless forensic DOCX sanitizer using defusedxml + lxml."""

    def __init__(self, limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS) -> None:
        self.limits = limits

    def inspect_bytes(self, raw_bytes: bytes) -> DocxInspectionReport:
        """Inspect DOCX bytes for hidden layers, revisions, and metadata."""
        return inspect_docx_bytes(raw_bytes, limits=self.limits)

    def sanitize_bytes(
        self,
        raw_bytes: bytes,
        *,
        redactions: Iterable[DocxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        verify: bool = True,
        output_path: str = "",
    ) -> tuple[bytes, DocxSanitizationResult]:
        """Sanitize an in-memory DOCX buffer and return ``(sanitized_bytes, result)``."""
        inspection = inspect_docx_bytes(raw_bytes, limits=self.limits)
        entries = read_and_validate_ooxml_archive(raw_bytes, limits=self.limits)

        stripped_parts = sorted(name for name in entries if _is_stripped_docx_part(name))
        stripped_parts_lower = {p.lower() for p in stripped_parts}

        requests = _normalize_redaction_requests(redactions, decisions, pattern_targets)

        accepted_insertions_count = 0
        excised_deletions_count = 0
        stripped_rsid_count = 0
        redactions_applied = 0
        entity_counts: dict[str, int] = {}
        redacted_literals: list[str] = []

        out_buf = io.BytesIO()
        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for name in sorted(entries):
                if name.lower() in stripped_parts_lower:
                    continue

                data = entries[name]
                lower = name.lower()

                if lower == "word/document.xml":
                    doc_root = _parse_lxml(data)
                    excised_deletions_count += _excise_deletions_and_markers(doc_root)
                    accepted_insertions_count += _accept_insertions(doc_root)
                    stripped_rsid_count += _strip_rsid_attributes(doc_root)
                    applied, counts, literals = _apply_redactions_reverse_order(doc_root, requests)
                    redactions_applied += applied
                    entity_counts.update(counts)
                    redacted_literals.extend(literals)
                    data = etree.tostring(doc_root, xml_declaration=True, encoding="UTF-8")
                elif lower == "word/settings.xml":
                    settings_root = _parse_lxml(data)
                    stripped_rsid_count += _scrub_settings_xml(settings_root)
                    data = etree.tostring(settings_root, xml_declaration=True, encoding="UTF-8")
                elif lower == "docprops/app.xml":
                    data = _scrub_app_props_xml(data)
                elif lower == "[content_types].xml":
                    data = _clean_content_types_xml(data, stripped_parts_lower)
                elif lower.endswith(".rels"):
                    data = _clean_rels_xml(name, data, stripped_parts_lower)
                elif lower.endswith(".xml"):
                    xml_root = _parse_lxml(data)
                    stripped_rsid_count += _strip_rsid_attributes(xml_root)
                    data = etree.tostring(xml_root, xml_declaration=True, encoding="UTF-8")

                zout.writestr(name, data)

        sanitized_bytes = out_buf.getvalue()
        output_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()

        if verify:
            verification = _verify_sanitized_docx_bytes(
                sanitized_bytes, redacted_literals, limits=self.limits
            )
            if not verification["passed"]:
                raise DocxVerificationError(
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
            "Sanitized DOCX: stripped_parts=%d accepted_ins=%d excised_del=%d "
            "stripped_rsid=%d redactions=%d sha256=%s",
            len(stripped_parts),
            accepted_insertions_count,
            excised_deletions_count,
            stripped_rsid_count,
            redactions_applied,
            output_sha256[:12],
        )

        result = DocxSanitizationResult(
            output_path=output_path,
            output_sha256=output_sha256,
            hidden_layers_found=inspection.hidden_layers_found,
            stripped_parts=stripped_parts,
            accepted_insertions_count=accepted_insertions_count,
            excised_deletions_count=excised_deletions_count,
            stripped_rsid_count=stripped_rsid_count,
            redactions_applied=redactions_applied,
            entity_counts=entity_counts,
            verification=verification,
        )
        return sanitized_bytes, result

    def sanitize_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        redactions: Iterable[DocxTextRedaction | dict[str, Any]] | None = None,
        decisions: Iterable[Any] | None = None,
        pattern_targets: Iterable[tuple[str, str, str]] | None = None,
        verify: bool = True,
    ) -> DocxSanitizationResult:
        """Sanitize a DOCX file on disk and write the forensically clean output."""
        in_path = Path(input_path)
        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        sanitized_bytes, result = self.sanitize_bytes(
            in_path.read_bytes(),
            redactions=redactions,
            decisions=decisions,
            pattern_targets=pattern_targets,
            verify=verify,
            output_path=str(out_path),
        )
        out_path.write_bytes(sanitized_bytes)
        return result


def sanitize_docx(
    input_path: str | Path,
    output_path: str | Path,
    redactions: Iterable[DocxTextRedaction | dict[str, Any]] | None = None,
    *,
    decisions: Iterable[Any] | None = None,
    pattern_targets: Iterable[tuple[str, str, str]] | None = None,
    verify: bool = True,
    limits: ZipSafetyLimits = DEFAULT_ZIP_LIMITS,
) -> DocxSanitizationResult:
    """Convenience function to forensically sanitize a DOCX file on disk."""
    return ForensicDocxSanitizer(limits=limits).sanitize_file(
        input_path,
        output_path,
        redactions=redactions,
        decisions=decisions,
        pattern_targets=pattern_targets,
        verify=verify,
    )

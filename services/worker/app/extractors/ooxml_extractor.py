"""OOXML extractors (DOCX and XLSX) using ZipBombGuard, defusedxml, and lxml."""

from __future__ import annotations

import re
from dataclasses import dataclass

from lxml import etree

from app.extractors.base import (
    MAX_DOCUMENT_PAGES,
    SpanDocumentBuilder,
    clamp_bbox,
    sequential_vertical_bboxes,
)
from app.extractors.exceptions import CorruptedDocumentError, PageLimitExceededError
from app.extractors.guards import (
    MIME_DOCX,
    MIME_XLSX,
    ZipPreflightResult,
    inspect_and_load_zip,
    safe_parse_xml,
    sniff_mime_type,
)
from app.schemas.contracts import NormalizedDocument, SpanSource

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_TC_NS = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"

_CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")


def _local_name(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _w_attr(elem: etree._Element, attr: str) -> str | None:
    return elem.get(f"{{{_W_NS}}}{attr}") or elem.get(attr)


@dataclass(frozen=True, slots=True)
class _PendingSpan:
    page_number: int
    text: str
    source: SpanSource


def _extract_run_text(run_elem: etree._Element, *, deleted: bool = False) -> str:
    parts: list[str] = []
    for child in run_elem:
        name = _local_name(child.tag)
        if (not deleted and name == "t" and child.text) or (
            deleted and name in ("delText", "t") and child.text
        ):
            parts.append(child.text)
        elif name == "tab":
            parts.append("\t")
        elif name in ("br", "cr"):
            parts.append("\n")
    return "".join(parts)


def _extract_paragraph_segments(
    p_elem: etree._Element,
    *,
    base_source: SpanSource,
    found_ins: list[bool],
    found_del: list[bool],
) -> list[tuple[str, SpanSource]]:
    """Extract ordered (text, source) segments from a w:p, separating w:ins and w:del."""
    segments: list[tuple[str, SpanSource]] = []
    body_buf: list[str] = []

    def flush_body() -> None:
        if body_buf:
            joined = "".join(body_buf).strip()
            body_buf.clear()
            if joined:
                segments.append((joined, base_source))

    def collect_descendant_runs(node: etree._Element, *, deleted: bool) -> str:
        buf: list[str] = []
        for sub in node.iter():
            sname = _local_name(sub.tag)
            if sname == "r":
                buf.append(_extract_run_text(sub, deleted=deleted))
        return "".join(buf).strip()

    def walk(node: etree._Element) -> None:
        for child in node:
            cname = _local_name(child.tag)
            if cname == "r":
                body_buf.append(_extract_run_text(child, deleted=False))
            elif cname == "ins":
                found_ins[0] = True
                flush_body()
                ins_text = collect_descendant_runs(child, deleted=False)
                if ins_text:
                    segments.append((ins_text, SpanSource.DOCX_REVISION))
            elif cname == "del":
                found_del[0] = True
                flush_body()
                del_text = collect_descendant_runs(child, deleted=True)
                if del_text:
                    segments.append((del_text, SpanSource.DOCX_REVISION))
            elif cname in ("hyperlink", "smartTag", "sdt", "sdtContent", "fldSimple"):
                walk(child)

    walk(p_elem)
    flush_body()
    return segments


def _extract_docx_container(
    container: etree._Element,
    *,
    page_number: int,
    base_source: SpanSource,
    found_ins: list[bool],
    found_del: list[bool],
    out: list[_PendingSpan],
) -> None:
    """Recursively extract paragraphs and tables in document order from a DOCX XML element."""
    for child in container:
        cname = _local_name(child.tag)
        if cname == "p":
            for seg_text, seg_source in _extract_paragraph_segments(
                child,
                base_source=base_source,
                found_ins=found_ins,
                found_del=found_del,
            ):
                out.append(
                    _PendingSpan(page_number=page_number, text=seg_text, source=seg_source)
                )
        elif cname == "tbl":
            for row in child:
                if _local_name(row.tag) == "tr":
                    for cell in row:
                        if _local_name(cell.tag) == "tc":
                            _extract_docx_container(
                                cell,
                                page_number=page_number,
                                base_source=base_source,
                                found_ins=found_ins,
                                found_del=found_del,
                                out=out,
                            )
        elif cname in ("sdt", "sdtContent"):
            _extract_docx_container(
                child,
                page_number=page_number,
                base_source=base_source,
                found_ins=found_ins,
                found_del=found_del,
                out=out,
            )


def _has_rsid_attributes(root: etree._Element) -> bool:
    for elem in root.iter():
        for attr_name in elem.attrib:
            local_attr = attr_name.rsplit("}", 1)[-1]
            if local_attr.startswith("rsid"):
                return True
    return False


class DocxExtractor:
    """DOCX extractor using ZipBombGuard + defusedxml + lxml."""

    supported_mime_types: tuple[str, ...] = (MIME_DOCX,)

    def supports(self, mime_type: str) -> bool:
        return mime_type == MIME_DOCX

    def extract(
        self,
        data: bytes,
        *,
        document_id: str,
        mime_type: str | None = None,
        filename: str | None = None,
        _preflight: ZipPreflightResult | None = None,
    ) -> NormalizedDocument:
        zip_res = _preflight or inspect_and_load_zip(data)
        detected = sniff_mime_type(
            data,
            filename=filename,
            expected_mime=mime_type or MIME_DOCX,
            zip_preflight=zip_res,
        )

        entries = zip_res.entries
        doc_bytes = entries.get("word/document.xml")
        if doc_bytes is None:
            raise CorruptedDocumentError("DOCX package is missing word/document.xml")

        doc_root = safe_parse_xml(doc_bytes, part_name="word/document.xml")
        body = doc_root.find(f"{{{_W_NS}}}body")
        if body is None:
            body = doc_root

        pending: list[_PendingSpan] = []
        hidden_layers: list[str] = []
        found_ins = [False]
        found_del = [False]

        # 1. Body paragraphs & tables
        _extract_docx_container(
            body,
            page_number=1,
            base_source=SpanSource.DOCX_BODY,
            found_ins=found_ins,
            found_del=found_del,
            out=pending,
        )

        # 2. Headers and footers
        hf_parts = sorted(
            name
            for name in entries
            if re.fullmatch(r"word/(header|footer)\d*\.xml", name)
        )
        hf_before = len(pending)
        for part in hf_parts:
            hf_root = safe_parse_xml(entries[part], part_name=part)
            _extract_docx_container(
                hf_root,
                page_number=1,
                base_source=SpanSource.DOCX_HEADER_FOOTER,
                found_ins=found_ins,
                found_del=found_del,
                out=pending,
            )
        if hf_parts and (len(pending) > hf_before):
            hidden_layers.append("docx_headers_footers")

        # 3. Footnotes and endnotes
        for note_part, elem_tag, flag_name in (
            ("word/footnotes.xml", "footnote", "docx_footnotes"),
            ("word/endnotes.xml", "endnote", "docx_endnotes"),
        ):
            note_bytes = entries.get(note_part)
            if note_bytes is None:
                continue
            note_root = safe_parse_xml(note_bytes, part_name=note_part)
            before_notes = len(pending)
            for note_el in note_root.findall(f"{{{_W_NS}}}{elem_tag}"):
                note_type = _w_attr(note_el, "type")
                if note_type in ("separator", "continuationSeparator"):
                    continue
                _extract_docx_container(
                    note_el,
                    page_number=1,
                    base_source=SpanSource.DOCX_BODY,
                    found_ins=found_ins,
                    found_del=found_del,
                    out=pending,
                )
            if len(pending) > before_notes:
                hidden_layers.append(flag_name)

        # 4. Comments
        comments_bytes = entries.get("word/comments.xml")
        if comments_bytes is not None:
            comments_root = safe_parse_xml(comments_bytes, part_name="word/comments.xml")
            before_comments = len(pending)
            for comment_el in comments_root.findall(f"{{{_W_NS}}}comment"):
                author = _w_attr(comment_el, "author")
                comment_spans: list[_PendingSpan] = []
                _extract_docx_container(
                    comment_el,
                    page_number=1,
                    base_source=SpanSource.DOCX_COMMENT,
                    found_ins=found_ins,
                    found_del=found_del,
                    out=comment_spans,
                )
                if comment_spans:
                    if author:
                        combined = " ".join(s.text for s in comment_spans)
                        pending.append(
                            _PendingSpan(
                                page_number=1,
                                text=f"[{author}] {combined}",
                                source=SpanSource.DOCX_COMMENT,
                            )
                        )
                    else:
                        pending.extend(comment_spans)
            if len(pending) > before_comments:
                hidden_layers.append("docx_comments")

        # 5. Hidden revision/property/OLE markers
        if found_ins[0]:
            hidden_layers.append("docx_tracked_insertions")
        if found_del[0]:
            hidden_layers.append("docx_tracked_deletions")
        if _has_rsid_attributes(doc_root):
            hidden_layers.append("docx_rsid_history")
        if "docProps/core.xml" in entries:
            safe_parse_xml(entries["docProps/core.xml"], part_name="docProps/core.xml")
            hidden_layers.append("docx_core_properties")
        if "docProps/custom.xml" in entries:
            safe_parse_xml(entries["docProps/custom.xml"], part_name="docProps/custom.xml")
            hidden_layers.append("docx_custom_properties")
        if any(name.startswith("word/embeddings/") for name in entries):
            hidden_layers.append("docx_embedded_ole")

        builder = SpanDocumentBuilder(
            document_id=document_id,
            mime_type=detected,
            page_count=1,
        )
        for layer in hidden_layers:
            builder.add_hidden_layer(layer)

        bboxes = sequential_vertical_bboxes(len(pending))
        for item, bbox in zip(pending, bboxes, strict=True):
            builder.add_span(
                page_number=item.page_number,
                text=item.text,
                bbox=bbox,
                source=item.source,
                confidence=1.0,
            )

        return builder.build()


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _parse_cell_coords(ref: str | None, fallback_row: int, fallback_col: int) -> tuple[int, int]:
    if ref:
        match = _CELL_REF_RE.match(ref.strip())
        if match:
            col = _col_letters_to_index(match.group(1))
            row = max(0, int(match.group(2)) - 1)
            return row, col
    return fallback_row, fallback_col


def _normalize_ooxml_target(target: str) -> str:
    clean = target.lstrip("/")
    if not clean.startswith("xl/"):
        clean = f"xl/{clean}"
    return clean


def _parse_shared_strings(xml_bytes: bytes) -> list[str]:
    root = safe_parse_xml(xml_bytes, part_name="xl/sharedStrings.xml")
    strings: list[str] = []
    for si in root.findall(f"{{{_X_NS}}}si"):
        t_parts = [el.text for el in si.iter() if _local_name(el.tag) == "t" and el.text]
        strings.append("".join(t_parts))
    return strings


def _extract_xlsx_cell_value(cell: etree._Element, shared_strings: list[str]) -> str:
    cell_type = cell.get("t", "")
    v_elem = cell.find(f"{{{_X_NS}}}v")
    f_elem = cell.find(f"{{{_X_NS}}}f")
    is_elem = cell.find(f"{{{_X_NS}}}is")

    if cell_type == "s":
        if v_elem is not None and v_elem.text is not None:
            try:
                idx = int(v_elem.text.strip())
                if 0 <= idx < len(shared_strings):
                    return shared_strings[idx]
            except ValueError:
                pass
        return ""
    if cell_type == "inlineStr" and is_elem is not None:
        return "".join(
            el.text for el in is_elem.iter() if _local_name(el.tag) == "t" and el.text
        )
    if cell_type == "b" and v_elem is not None and v_elem.text is not None:
        return "TRUE" if v_elem.text.strip() == "1" else "FALSE"
    if v_elem is not None and v_elem.text is not None and v_elem.text != "":
        return v_elem.text
    if f_elem is not None and f_elem.text:
        return f"={f_elem.text}"
    return ""


class XlsxExtractor:
    """XLSX extractor surfacing visible cells, hidden/veryHidden sheets, and comments."""

    supported_mime_types: tuple[str, ...] = (MIME_XLSX,)

    def supports(self, mime_type: str) -> bool:
        return mime_type == MIME_XLSX

    def extract(
        self,
        data: bytes,
        *,
        document_id: str,
        mime_type: str | None = None,
        filename: str | None = None,
        _preflight: ZipPreflightResult | None = None,
    ) -> NormalizedDocument:
        zip_res = _preflight or inspect_and_load_zip(data)
        detected = sniff_mime_type(
            data,
            filename=filename,
            expected_mime=mime_type or MIME_XLSX,
            zip_preflight=zip_res,
        )

        entries = zip_res.entries
        wb_bytes = entries.get("xl/workbook.xml")
        if wb_bytes is None:
            raise CorruptedDocumentError("XLSX package is missing xl/workbook.xml")

        wb_root = safe_parse_xml(wb_bytes, part_name="xl/workbook.xml")

        rel_map: dict[str, str] = {}
        rels_bytes = entries.get("xl/_rels/workbook.xml.rels")
        if rels_bytes is not None:
            rels_root = safe_parse_xml(rels_bytes, part_name="xl/_rels/workbook.xml.rels")
            for rel in rels_root:
                if _local_name(rel.tag) == "Relationship":
                    rid = rel.get("Id")
                    target = rel.get("Target")
                    if rid and target:
                        rel_map[rid] = _normalize_ooxml_target(target)

        shared_strings: list[str] = []
        sst_bytes = entries.get("xl/sharedStrings.xml")
        if sst_bytes is not None:
            shared_strings = _parse_shared_strings(sst_bytes)

        sheet_elems = wb_root.findall(f".//{{{_X_NS}}}sheet")
        sheet_count = max(len(sheet_elems), 1)
        if sheet_count > MAX_DOCUMENT_PAGES:
            raise PageLimitExceededError(
                f"XLSX sheet count {sheet_count} exceeds limit of {MAX_DOCUMENT_PAGES}"
            )

        builder = SpanDocumentBuilder(
            document_id=document_id,
            mime_type=detected,
            page_count=sheet_count,
        )

        # Workbook-level hidden properties & defined names
        defined_names = wb_root.findall(f".//{{{_X_NS}}}definedName")
        if defined_names:
            builder.add_hidden_layer("xlsx_defined_names")
        if "docProps/core.xml" in entries:
            safe_parse_xml(entries["docProps/core.xml"], part_name="docProps/core.xml")
            builder.add_hidden_layer("xlsx_core_properties")
        if "docProps/custom.xml" in entries:
            safe_parse_xml(entries["docProps/custom.xml"], part_name="docProps/custom.xml")
            builder.add_hidden_layer("xlsx_custom_properties")

        for sheet_idx, sheet_el in enumerate(sheet_elems, start=1):
            sheet_name = sheet_el.get("name", f"Sheet{sheet_idx}")
            state = sheet_el.get("state", "visible")
            rid = sheet_el.get(f"{{{_R_NS}}}id")
            sheet_path = rel_map.get(rid or "", f"xl/worksheets/sheet{sheet_idx}.xml")

            if state == "hidden":
                builder.add_hidden_layer(f"xlsx_hidden_sheet:{sheet_name}")
                cell_source = SpanSource.XLSX_HIDDEN_SHEET
            elif state == "veryHidden":
                builder.add_hidden_layer(f"xlsx_very_hidden_sheet:{sheet_name}")
                cell_source = SpanSource.XLSX_HIDDEN_SHEET
            else:
                cell_source = SpanSource.XLSX_CELL

            sheet_bytes = entries.get(sheet_path)
            if sheet_bytes is None:
                continue

            sheet_root = safe_parse_xml(sheet_bytes, part_name=sheet_path)
            parsed_cells: list[tuple[int, int, str]] = []
            max_row = 0
            max_col = 0

            for r_idx, row_el in enumerate(sheet_root.findall(f".//{{{_X_NS}}}row")):
                for c_idx, cell_el in enumerate(row_el.findall(f"{{{_X_NS}}}c")):
                    val = _extract_xlsx_cell_value(cell_el, shared_strings).strip()
                    if not val:
                        continue
                    row_pos, col_pos = _parse_cell_coords(cell_el.get("r"), r_idx, c_idx)
                    max_row = max(max_row, row_pos)
                    max_col = max(max_col, col_pos)
                    parsed_cells.append((row_pos, col_pos, val))

            total_rows = max(max_row + 1, 1)
            total_cols = max(max_col + 1, 1)
            for row_pos, col_pos, val in parsed_cells:
                bbox = clamp_bbox(
                    col_pos / total_cols,
                    row_pos / total_rows,
                    (col_pos + 1) / total_cols,
                    (row_pos + 1) / total_rows,
                )
                builder.add_span(
                    page_number=sheet_idx,
                    text=val,
                    bbox=bbox,
                    source=cell_source,
                    confidence=1.0,
                )

        # Comments (legacy xl/comments*.xml & modern xl/threadedComments/*.xml)
        comment_parts = sorted(
            name
            for name in entries
            if re.fullmatch(r"xl/comments\d*\.xml", name)
            or re.fullmatch(r"xl/threadedComments/threadedComment\d*\.xml", name)
        )
        comment_texts: list[str] = []
        for cpart in comment_parts:
            croot = safe_parse_xml(entries[cpart], part_name=cpart)
            if "threadedComments" in cpart:
                for tc in croot.findall(f".//{{{_TC_NS}}}threadedComment"):
                    txt_el = tc.find(f"{{{_TC_NS}}}text")
                    if txt_el is not None and txt_el.text and txt_el.text.strip():
                        comment_texts.append(txt_el.text.strip())
            else:
                for cm in croot.findall(f".//{{{_X_NS}}}comment"):
                    txt = "".join(
                        el.text for el in cm.iter() if _local_name(el.tag) == "t" and el.text
                    ).strip()
                    if txt:
                        comment_texts.append(txt)

        if comment_texts:
            builder.add_hidden_layer("xlsx_comments")
            for txt, bbox in zip(
                comment_texts,
                sequential_vertical_bboxes(len(comment_texts)),
                strict=True,
            ):
                builder.add_span(
                    page_number=1,
                    text=txt,
                    bbox=bbox,
                    source=SpanSource.XLSX_COMMENT,
                    confidence=1.0,
                )

        return builder.build()


class OoxmlExtractor:
    """Unified OOXML adapter dispatching validated ZIP containers to DOCX or XLSX."""

    supported_mime_types: tuple[str, ...] = (MIME_DOCX, MIME_XLSX)

    def __init__(self) -> None:
        self._docx = DocxExtractor()
        self._xlsx = XlsxExtractor()

    def supports(self, mime_type: str) -> bool:
        return mime_type in self.supported_mime_types

    def extract(
        self,
        data: bytes,
        *,
        document_id: str,
        mime_type: str | None = None,
        filename: str | None = None,
    ) -> NormalizedDocument:
        zip_res = inspect_and_load_zip(data)
        detected = sniff_mime_type(
            data,
            filename=filename,
            expected_mime=mime_type,
            zip_preflight=zip_res,
        )
        if detected == MIME_DOCX:
            return self._docx.extract(
                data,
                document_id=document_id,
                mime_type=detected,
                filename=filename,
                _preflight=zip_res,
            )
        return self._xlsx.extract(
            data,
            document_id=document_id,
            mime_type=detected,
            filename=filename,
            _preflight=zip_res,
        )

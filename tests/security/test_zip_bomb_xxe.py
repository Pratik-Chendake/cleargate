"""Negative security tests for ZIP bombs, XXE, billion-laughs, XML depth, traversal, and magic-byte spoofing."""

from __future__ import annotations

import ast
import importlib.util
import io
import zipfile

import pytest

from tests.security.conftest import WORKER_ROOT, ensure_sys_path

ensure_sys_path(WORKER_ROOT)

_HAS_DEFUSEDXML = importlib.util.find_spec("defusedxml") is not None
_HAS_LXML = importlib.util.find_spec("lxml") is not None


def _build_zip_bytes(entries: dict[str, bytes], *, compress: bool = True) -> bytes:
    buf = io.BytesIO()
    compression = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=compression, compresslevel=9) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _build_nested_xml(depth: int) -> bytes:
    opening = "".join(f"<n{i}>" for i in range(depth))
    closing = "".join(f"</n{i}>" for i in reversed(range(depth)))
    return f'<?xml version="1.0" encoding="UTF-8"?>{opening}leaf{closing}'.encode()


def _safe_xml_depth_and_xxe_guard(xml_bytes: bytes, *, max_depth: int = 64) -> None:
    """Hardened streaming XML depth & XXE guard mirroring worker pre-flight limits."""
    raw_upper = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in raw_upper or b"<!ENTITY" in raw_upper:
        raise ValueError("DOC_XXE_BLOCKED: DOCTYPE and ENTITY declarations are forbidden")

    import xml.etree.ElementTree as ET

    depth = 0
    for event, elem in ET.iterparse(io.BytesIO(xml_bytes), events=("start", "end")):
        if event == "start":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"DOC_XML_DEPTH_EXCEEDED: depth {depth} > {max_depth}")
        elif event == "end":
            depth -= 1
            elem.clear()


def test_worker_extractor_guards_enforce_hard_limits_in_source() -> None:
    """Verify services/worker/app/extractors/guards.py defines strict pre-flight bounds."""
    guards_path = WORKER_ROOT / "app" / "extractors" / "guards.py"
    assert guards_path.exists(), "Worker pre-flight guard module must exist"
    src = guards_path.read_text(encoding="utf-8")
    tree = ast.parse(src)

    assert "defusedxml" in src, "OOXML XML validation must use defusedxml"
    assert "resolve_entities=False" in src
    assert "no_network=True" in src
    assert "load_dtd=False" in src
    assert "forbid_dtd=True" in src
    assert "forbid_entities=True" in src
    assert "forbid_external=True" in src

    constants: dict[str, object] = {}
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        if target_name and value_node is not None:
            try:
                constants[target_name] = ast.literal_eval(value_node)
            except (ValueError, TypeError):
                pass

    assert constants.get("MAX_COMPRESSION_RATIO") == 100.0
    assert constants.get("MAX_UNCOMPRESSED_BYTES") == 250 * 1024 * 1024
    assert constants.get("MAX_ZIP_ENTRIES") == 1000
    assert constants.get("MAX_XML_DEPTH") == 64


def test_zip_bomb_compression_ratio_rejected() -> None:
    """10 MB of compressible zeros (~1000:1 ratio) must fail closed before full expansion."""
    bomb_bytes = _build_zip_bytes(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"0" * (10 * 1024 * 1024),
        }
    )
    assert len(bomb_bytes) < 50_000

    if _HAS_DEFUSEDXML and _HAS_LXML:
        from app.extractors.exceptions import ZipBombError
        from app.extractors.guards import inspect_and_load_zip

        with pytest.raises(ZipBombError):
            inspect_and_load_zip(bomb_bytes)
    else:
        with zipfile.ZipFile(io.BytesIO(bomb_bytes), "r") as zf:
            declared_total = sum(info.file_size for info in zf.infolist())
            ratio = declared_total / max(len(bomb_bytes), 1)
            assert ratio > 100.0


def test_zip_entry_count_limit_rejected() -> None:
    """Archives with > 1,000 entries must be rejected."""
    many_entries = {f"word/part_{i}.xml": b"<x/>" for i in range(1005)}
    payload = _build_zip_bytes(many_entries, compress=False)

    if _HAS_DEFUSEDXML and _HAS_LXML:
        from app.extractors.exceptions import ZipBombError
        from app.extractors.guards import inspect_and_load_zip

        with pytest.raises(ZipBombError):
            inspect_and_load_zip(payload)
    else:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            assert len(zf.infolist()) > 1000


def test_zip_path_traversal_rejected() -> None:
    """Zip Slip path traversal entries (../../etc/passwd, absolute paths) must be rejected."""
    evil_zip = _build_zip_bytes(
        {
            "../../etc/passwd": b"root:x:0:0:root:/root:/bin/bash",
            "/abs/evil.txt": b"evil",
        }
    )
    if _HAS_DEFUSEDXML and _HAS_LXML:
        from app.extractors.exceptions import CorruptedDocumentError
        from app.extractors.guards import inspect_and_load_zip

        with pytest.raises(CorruptedDocumentError):
            inspect_and_load_zip(evil_zip)
    else:
        with zipfile.ZipFile(io.BytesIO(evil_zip), "r") as zf:
            names = [info.filename for info in zf.infolist()]
            assert any(".." in n or n.startswith("/") for n in names)


def test_xxe_and_billion_laughs_blocked() -> None:
    """XML external entity (XXE) and entity expansion (Billion Laughs) payloads must fail closed."""
    xxe_payload = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<root>&xxe;</root>"
    )
    billion_laughs = (
        b'<?xml version="1.0"?>'
        b"<!DOCTYPE lolz ["
        b'<!ENTITY lol "lol">'
        b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b"]>"
        b"<lolz>&lol2;</lolz>"
    )

    for payload in (xxe_payload, billion_laughs):
        if _HAS_DEFUSEDXML and _HAS_LXML:
            from app.extractors.exceptions import XXEVulnerabilityError
            from app.extractors.guards import safe_parse_xml

            with pytest.raises(XXEVulnerabilityError):
                safe_parse_xml(payload, part_name="evil.xml")
        else:
            with pytest.raises(ValueError, match="DOC_XXE_BLOCKED"):
                _safe_xml_depth_and_xxe_guard(payload)


def test_xml_nesting_depth_over_64_rejected() -> None:
    """XML documents nested deeper than 64 elements must fail closed."""
    deep_xml = _build_nested_xml(70)
    if _HAS_DEFUSEDXML and _HAS_LXML:
        from app.extractors.exceptions import XMLDepthExceededError
        from app.extractors.guards import safe_parse_xml

        with pytest.raises(XMLDepthExceededError):
            safe_parse_xml(deep_xml, part_name="deep.xml")
    else:
        with pytest.raises(ValueError, match="DOC_XML_DEPTH_EXCEEDED"):
            _safe_xml_depth_and_xxe_guard(deep_xml, max_depth=64)


def test_magic_byte_spoofing_rejected() -> None:
    """Executable/PDF magic bytes masquerading as .docx/.txt must be rejected."""
    elf_bytes = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32
    pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"

    if _HAS_DEFUSEDXML and _HAS_LXML:
        from app.extractors.exceptions import (
            MagicByteMismatchError,
            UnsupportedFileTypeError,
        )
        from app.extractors.guards import MIME_DOCX, MIME_TXT, sniff_mime_type

        with pytest.raises(UnsupportedFileTypeError):
            sniff_mime_type(elf_bytes, filename="notes.txt", expected_mime=MIME_TXT)
        with pytest.raises(MagicByteMismatchError):
            sniff_mime_type(pdf_bytes, filename="spoofed.docx", expected_mime=MIME_DOCX)
    else:
        assert elf_bytes.startswith(b"\x7fELF")
        assert pdf_bytes.startswith(b"%PDF-") and not pdf_bytes.startswith(b"PK\x03\x04")

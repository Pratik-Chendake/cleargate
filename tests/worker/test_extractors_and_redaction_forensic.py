"""Forensic extraction, redaction, and fail-closed verification tests on golden fixtures."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path

import openpyxl
import pikepdf
from app.classifier.pipeline import DetectionPipeline
from app.extractors.registry import extract_document
from app.redaction.docx_forensic import sanitize_docx
from app.redaction.models import BBoxNormalized, PdfSanitizeOptions, RedactionDecision
from app.redaction.pdf_forensic import sanitize_pdf
from app.redaction.txt_redactor import redact_text
from app.redaction.verifier import PostExportVerifier
from app.redaction.xlsx_csv_forensic import sanitize_csv, sanitize_xlsx

REPO_ROOT = Path(__file__).resolve().parents[2]
SPIKE_100_DIR = REPO_ROOT / "fixtures" / "synthetic" / "spike_100"


def _load_fixture(sub_type: str) -> tuple[dict, bytes]:
    manifest = json.loads((SPIKE_100_DIR / "manifest.json").read_text(encoding="utf-8"))
    doc = next(d for d in manifest["documents"] if d["sub_type"] == sub_type)
    return doc, (SPIKE_100_DIR / doc["relative_path"]).read_bytes()


def test_pdf_js_hidden_sanitization_and_fail_closed_verification(tmp_path: Path) -> None:
    doc, raw = _load_fixture("pdf_js_hidden")
    src = tmp_path / "in_js.pdf"
    dst = tmp_path / "out_clean.pdf"
    src.write_bytes(raw)

    nd = extract_document(raw, document_id=doc["doc_id"], mime_type=doc["mime_type"], filename="in_js.pdf")
    assert "pdf_javascript" in nd.hidden_layers_found
    assert "pdf_annotations" in nd.hidden_layers_found
    assert "pdf_xmp_metadata" in nd.hidden_layers_found

    pipe = DetectionPipeline(hmac_key=b"test-pdf-key")
    det = pipe.run(nd)
    decisions = [
        RedactionDecision(
            page_number=c.page_number,
            bbox=BBoxNormalized(**c.bbox.model_dump()),
            entity_type=c.entity_type,
            action=c.recommended_action.value,
            masked_replacement=c.masked_preview if c.recommended_action.value == "MASK_LAST4" else None,
            label_text=c.masked_preview if c.entity_type == "AADHAAR" else f"[REDACTED-{c.entity_type}]",
            is_manual_box=False,
        )
        for c in det.candidates
    ]
    assert decisions

    verifier = PostExportVerifier(require_ocr_for_redactions=False)
    out = sanitize_pdf(
        src,
        dst,
        decisions=decisions,
        options=PdfSanitizeOptions(paranoid_rasterize_all_pages=False),
        post_verifier=verifier,
    )
    assert out.verification.passed is True
    assert out.verification.residual_matches == 0
    assert out.verification.metadata_stripped is True
    assert out.verification.hidden_layers_stripped is True
    assert 1 in out.pages_rasterized

    # Structural check with pikepdf: zero /JavaScript, /OpenAction, /AA, /Annots, /Outlines, /OCProperties, /Info, XMP
    with pikepdf.open(dst) as cleaned:
        root = cleaned.Root
        for forbidden_key in ("/OpenAction", "/AA", "/Outlines", "/AcroForm", "/OCProperties"):
            assert forbidden_key not in root
        if "/Names" in root:
            assert "/JavaScript" not in root["/Names"]
            assert "/EmbeddedFiles" not in root["/Names"]
        assert "/Metadata" not in root
        assert len(cleaned.docinfo) == 0
        for page in cleaned.pages:
            assert "/Annots" not in page

    # Ensure single %%EOF (no incremental update history)
    dst_bytes = dst.read_bytes()
    assert dst_bytes.count(b"%%EOF") == 1

    # Re-run PostExportVerifier directly against raw entity targets
    raw_targets = [e["value"] for e in doc["expected_entities"]]
    report = verifier.verify(dst, file_format="pdf", redacted_targets=raw_targets, decisions=decisions)
    assert report.passed is True
    assert report.residual_matches == 0


def test_docx_tracked_changes_comments_and_redactions(tmp_path: Path) -> None:
    doc, raw = _load_fixture("docx_tracked_comments")
    src = tmp_path / "in.docx"
    dst = tmp_path / "out.docx"
    src.write_bytes(raw)

    nd = extract_document(raw, document_id=doc["doc_id"], mime_type=doc["mime_type"], filename="in.docx")
    assert "docx_tracked_deletions" in nd.hidden_layers_found
    assert "docx_comments" in nd.hidden_layers_found

    pan_ent = next(e for e in doc["expected_entities"] if e["entity_type"] == "PAN" and e["location"] == "body")
    res = sanitize_docx(
        src,
        dst,
        pattern_targets=[(pan_ent["value"], "PAN", "[REDACTED-PAN]")],
        verify=True,
    )
    assert res.to_redaction_output().verification.passed is True
    assert dst.is_file()

    with zipfile.ZipFile(dst, "r") as zf:
        names = set(zf.namelist())
        for stripped_part in (
            "word/comments.xml",
            "docProps/core.xml",
            "docProps/custom.xml",
            "word/header1.xml",
            "word/footer1.xml",
        ):
            assert stripped_part not in names
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        assert "w:del" not in doc_xml
        assert "w:ins" not in doc_xml
        assert "rsid" not in doc_xml.lower()
        assert pan_ent["value"] not in doc_xml


def test_xlsx_hidden_sheets_and_csv_owasp_escaping(tmp_path: Path) -> None:
    doc_x, raw_x = _load_fixture("xlsx_hidden_sheets")
    src_x = tmp_path / "in.xlsx"
    dst_x = tmp_path / "out.xlsx"
    src_x.write_bytes(raw_x)

    pan_vis = next(e["value"] for e in doc_x["expected_entities"] if e["entity_type"] == "PAN" and e["location"] == "body")
    res_x = sanitize_xlsx(
        src_x,
        dst_x,
        pattern_targets=[(pan_vis, "PAN", "[REDACTED-PAN]")],
        verify=True,
    )
    assert res_x.to_redaction_output().verification.passed is True

    wb = openpyxl.load_workbook(dst_x)
    assert wb.sheetnames == ["Vendor_Ledger"]
    assert wb["Vendor_Ledger"]["C2"].comment is None
    assert len(wb.defined_names) == 0

    doc_c, raw_c = _load_fixture("csv_formula_injection")
    src_c = tmp_path / "in.csv"
    dst_c = tmp_path / "out.csv"
    src_c.write_bytes(raw_c)

    pan_c = next(e["value"] for e in doc_c["expected_entities"] if e["entity_type"] == "PAN")
    res_c = sanitize_csv(
        src_c,
        dst_c,
        pattern_targets=[(pan_c, "PAN", "[REDACTED-PAN]")],
        verify=True,
    )
    assert res_c.to_redaction_output().verification.passed is True

    rows = list(csv.reader(io.StringIO(dst_c.read_text(encoding="utf-8"))))
    for row in rows[1:]:
        for cell in row:
            if cell:
                assert not cell[0] in ("=", "+", "-", "@", "\t", "\r"), f"Unescaped formula cell: {cell!r}"
    assert pan_c not in dst_c.read_text(encoding="utf-8")


def test_txt_redactor_deterministic_masking() -> None:
    sample = "Aadhaar: 2345 6789 0125 | PAN: ABCDE1234F"
    out = redact_text(
        sample,
        spans=[
            {"char_start": 9, "char_end": 23, "entity_type": "AADHAAR", "action": "MASK_LAST4"},
            {"char_start": 31, "char_end": 41, "entity_type": "PAN", "action": "REDACT"},
        ],
    )
    assert "XXXX XXXX 0125" in out.redacted_text
    assert "ABCDE1234F" not in out.redacted_text

"""End-to-end synthetic document pipeline & control-plane round-trip tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pikepdf
from app.classifier.pipeline import DetectionPipeline
from app.extractors.registry import extract_document
from app.redaction.docx_forensic import sanitize_docx
from app.redaction.models import BBoxNormalized, PdfSanitizeOptions, RedactionDecision
from app.redaction.pdf_forensic import sanitize_pdf
from app.redaction.verifier import PostExportVerifier
from app.redaction.xlsx_csv_forensic import sanitize_csv, sanitize_xlsx

REPO_ROOT = Path(__file__).resolve().parents[2]
SPIKE_100 = REPO_ROOT / "fixtures" / "synthetic" / "spike_100"


def _fixture_by_subtype(sub_type: str) -> tuple[dict, Path]:
    manifest = json.loads((SPIKE_100 / "manifest.json").read_text(encoding="utf-8"))
    doc = next(d for d in manifest["documents"] if d["sub_type"] == sub_type)
    return doc, SPIKE_100 / doc["relative_path"]


def test_e2e_worker_zero_leak_across_all_archetypes(tmp_path: Path) -> None:
    """Run extract -> detect -> sanitize -> PostExportVerifier across all 6 corpus archetypes."""
    pipe = DetectionPipeline(hmac_key=b"e2e-hmac-key")
    verifier = PostExportVerifier(require_ocr_for_redactions=True)

    # 1. PDFs (GST invoice, KYC packet, multi-col CV, JS-embedded PDF)
    for sub in ("gst_digital_pdf", "kyc_digital_pdf", "cv_two_col_pdf", "pdf_js_hidden"):
        doc, src_path = _fixture_by_subtype(sub)
        raw = src_path.read_bytes()
        nd = extract_document(raw, document_id=doc["doc_id"], mime_type=doc["mime_type"], filename=src_path.name)
        det = pipe.run(nd)
        assert len(det.candidates) > 0, f"Expected candidates in {sub}"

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
        out_path = tmp_path / f"{doc['doc_id']}_clean.pdf"
        red_out = sanitize_pdf(
            src_path,
            out_path,
            decisions=decisions,
            options=PdfSanitizeOptions(burn_labels=False),
            post_verifier=verifier,
        )
        assert red_out.verification.passed is True
        assert red_out.verification.residual_matches == 0
        assert red_out.output_sha256 == hashlib.sha256(out_path.read_bytes()).hexdigest()

        raw_targets = [e["value"] for e in doc["expected_entities"]]
        ver_report = verifier.verify(out_path, file_format="pdf", redacted_targets=raw_targets, decisions=decisions)
        assert ver_report.passed is True
        assert ver_report.residual_matches == 0

        with pikepdf.open(out_path) as cleaned:
            assert len(cleaned.docinfo) == 0
            assert "/Metadata" not in cleaned.Root

    # 2. DOCX tracked changes + comments
    doc_dx, dx_path = _fixture_by_subtype("docx_tracked_comments")
    targets_dx = [(e["value"], e["entity_type"], f"[REDACTED-{e['entity_type']}]") for e in doc_dx["expected_entities"]]
    out_dx = tmp_path / "clean.docx"
    res_dx = sanitize_docx(dx_path, out_dx, pattern_targets=targets_dx, verify=True)
    assert res_dx.to_redaction_output().verification.passed is True
    rep_dx = verifier.verify(
        out_dx,
        file_format="docx",
        redacted_targets=[e["value"] for e in doc_dx["expected_entities"]],
    )
    assert rep_dx.passed is True

    # 3. XLSX hidden/veryHidden sheets & CSV formula injection
    doc_xl, xl_path = _fixture_by_subtype("xlsx_hidden_sheets")
    targets_xl = [(e["value"], e["entity_type"], f"[REDACTED-{e['entity_type']}]") for e in doc_xl["expected_entities"]]
    out_xl = tmp_path / "clean.xlsx"
    res_xl = sanitize_xlsx(xl_path, out_xl, pattern_targets=targets_xl, verify=True)
    assert res_xl.to_redaction_output().verification.passed is True
    rep_xl = verifier.verify(
        out_xl,
        file_format="xlsx",
        redacted_targets=[e["value"] for e in doc_xl["expected_entities"]],
    )
    assert rep_xl.passed is True

    doc_csv, csv_path = _fixture_by_subtype("csv_formula_injection")
    targets_csv = [(e["value"], e["entity_type"], f"[REDACTED-{e['entity_type']}]") for e in doc_csv["expected_entities"]]
    out_csv = tmp_path / "clean.csv"
    res_csv = sanitize_csv(csv_path, out_csv, pattern_targets=targets_csv, verify=True)
    assert res_csv.to_redaction_output().verification.passed is True
    rep_csv = verifier.verify(
        out_csv,
        file_format="csv",
        redacted_targets=[e["value"] for e in doc_csv["expected_entities"]],
    )
    assert rep_csv.passed is True

    # 4. Negative controls must emit zero PII candidates
    for neg_sub in ("neg_pdf", "neg_docx", "neg_xlsx", "neg_csv", "neg_txt"):
        neg_doc, neg_path = _fixture_by_subtype(neg_sub)
        nd_neg = extract_document(
            neg_path.read_bytes(),
            document_id=neg_doc["doc_id"],
            mime_type=neg_doc["mime_type"],
            filename=neg_path.name,
        )
        assert not any(
            h in nd_neg.hidden_layers_found
            for h in ("docx_tracked_deletions", "docx_comments", "pdf_javascript", "csv_formula_prefix")
        )
        assert not any(h.startswith(("xlsx_hidden_sheet", "xlsx_very_hidden_sheet")) for h in nd_neg.hidden_layers_found)
        det_neg = pipe.run(nd_neg)
        assert det_neg.candidates == [], f"False positive on {neg_sub}: {det_neg.candidates}"


def test_e2e_control_plane_and_worker_bridge_handshake(tmp_path: Path) -> None:
    """Exercise worker detection + sanitization paired with privacy-core API dev-bridge round-trip."""
    api_python = REPO_ROOT / "apps" / "api" / ".venv" / "Scripts" / "python.exe"
    assert api_python.is_file(), "apps/api/.venv must exist for E2E bridge verification"

    doc, src_path = _fixture_by_subtype("gst_digital_pdf")
    raw = src_path.read_bytes()
    nd = extract_document(raw, document_id=doc["doc_id"], mime_type=doc["mime_type"], filename=src_path.name)
    pipe = DetectionPipeline(hmac_key=b"e2e-bridge-hmac")
    det = pipe.run(nd)

    decisions = [
        RedactionDecision(
            page_number=c.page_number,
            bbox=BBoxNormalized(**c.bbox.model_dump()),
            entity_type=c.entity_type,
            action=c.recommended_action.value,
            masked_replacement=c.masked_preview if c.recommended_action.value == "MASK_LAST4" else None,
            label_text=f"[REDACTED-{c.entity_type}]",
            is_manual_box=False,
        )
        for c in det.candidates
    ]
    out_pdf = tmp_path / "bridge_sanitized.pdf"
    verifier = PostExportVerifier(require_ocr_for_redactions=True)
    red_out = sanitize_pdf(
        src_path,
        out_pdf,
        decisions=decisions,
        options=PdfSanitizeOptions(burn_labels=False),
        post_verifier=verifier,
    )

    bridge_payload = {
        "input_pdf_path": str(src_path),
        "output_pdf_path": str(out_pdf),
        "doc_category": det.doc_category.value,
        "entities": [
            {
                "id": f"00000000-0000-4000-8000-{idx:012d}",
                "entity_type": c.entity_type,
                "detector_source": c.detector_source,
                "confidence": c.confidence,
                "page_number": c.page_number,
                "bbox": c.bbox.model_dump(),
                "masked_preview": c.masked_preview,
                "recommended_action": c.recommended_action.value,
                "user_action_override": None,
                "requires_human_attention": c.requires_human_attention,
            }
            for idx, c in enumerate(det.candidates, start=1)
        ],
        "sanitization": {
            "output_sha256": red_out.output_sha256,
            "pages_rasterized": red_out.pages_rasterized,
            "entity_counts": red_out.entity_counts,
            "verification": red_out.verification.model_dump(),
        },
    }
    payload_file = tmp_path / "bridge_payload.json"
    payload_file.write_text(json.dumps(bridge_payload), encoding="utf-8")

    # Execute API-side dev-bridge flow inside apps/api/.venv
    api_script = f"""
import base64, hashlib, json, pathlib, sys, uuid
sys.path.insert(0, r"{REPO_ROOT / 'apps' / 'api'}")
from fastapi.testclient import TestClient
from app.core.config import Settings
from app.main import create_app

p = json.loads(pathlib.Path(r"{payload_file}").read_text(encoding="utf-8"))
in_bytes = pathlib.Path(p["input_pdf_path"]).read_bytes()
out_bytes = pathlib.Path(p["output_pdf_path"]).read_bytes()

app = create_app(Settings(environment="dev", enable_dev_spike_bridge=True, storage_backend="memory", job_dispatcher_backend="memory", kms_provider="local"))
with TestClient(app) as tc:
    tc.post("/api/v1/auth/register", json={{"email": "e2e@example.com", "password": "E2eStrongPassword!2026"}})
    t1 = tc.post("/api/v1/auth/login", json={{"email": "e2e@example.com", "password": "E2eStrongPassword!2026"}}).json()["access_token"]
    org_id = tc.post("/api/v1/orgs", json={{"name": "E2E Org", "region": "blr1"}}, headers={{"Authorization": f"Bearer {{t1}}"}}).json()["id"]
    t2 = tc.post("/api/v1/auth/login", json={{"email": "e2e@example.com", "password": "E2eStrongPassword!2026", "org_id": org_id}}).json()["access_token"]
    import pyotp
    mfa_sec = tc.post("/api/v1/auth/mfa/enroll", headers={{"Authorization": f"Bearer {{t2}}", "X-Org-ID": org_id}}).json()["secret"]
    t2 = tc.post("/api/v1/auth/mfa/verify", json={{"totp_code": pyotp.TOTP(mfa_sec).now()}}, headers={{"Authorization": f"Bearer {{t2}}", "X-Org-ID": org_id}}).json()["access_token"]
    hdrs = {{"Authorization": f"Bearer {{t2}}", "X-Org-ID": org_id}}

    pol_id = tc.post("/api/v1/policies", json={{"name": "E2E Policy", "compliance_profile": "INDIA_DPDP"}}, headers=hdrs).json()["id"]
    up = tc.post("/api/v1/documents/uploads", json={{"filename": "gst.pdf", "mime_type": "application/pdf", "byte_size": len(in_bytes), "sha256_hex": hashlib.sha256(in_bytes).hexdigest()}}, headers={{**hdrs, "Idempotency-Key": str(uuid.uuid4())}}).json()
    doc_id = up["doc_id"]
    assert tc.put(up["upload_url"], content=in_bytes, headers=up["headers"]).status_code == 200
    assert tc.post(f"/api/v1/documents/{{doc_id}}/finalize", json={{"page_count": 1}}, headers=hdrs).status_code == 202

    assert tc.post(f"/api/v1/dev-bridge/jobs/extraction/{{org_id}}/{{doc_id}}", json={{"doc_category": p["doc_category"], "entities": p["entities"]}}).status_code == 200
    san_resp = tc.post(f"/api/v1/documents/{{doc_id}}/sanitize", json={{"policy_id": pol_id, "output_format": "pdf"}}, headers={{**hdrs, "Idempotency-Key": str(uuid.uuid4())}})
    assert san_resp.status_code == 202, san_resp.text
    op_id = san_resp.json()["op_id"]

    san_payload = dict(p["sanitization"])
    san_payload["output_bytes_b64"] = base64.b64encode(out_bytes).decode("ascii")
    assert tc.post(f"/api/v1/dev-bridge/jobs/sanitization/{{org_id}}/{{doc_id}}/{{op_id}}", json=san_payload).status_code == 200

    status_resp = tc.get(f"/api/v1/documents/{{doc_id}}/sanitizations/{{op_id}}", headers=hdrs)
    assert status_resp.status_code == 200
    body = status_resp.json()
    assert body["status"] == "COMPLETED"
    assert body["certificate"]["output_sha256"] == p["sanitization"]["output_sha256"]
    assert body["download_url"] is not None
    dl = tc.get(body["download_url"])
    assert dl.status_code == 200 and hashlib.sha256(dl.content).hexdigest() == p["sanitization"]["output_sha256"]
    assert tc.delete(f"/api/v1/documents/{{doc_id}}", headers=hdrs).status_code == 204
print("E2E_BRIDGE_OK")
"""
    proc = subprocess.run(
        [str(api_python), "-c", api_script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "E2E_BRIDGE_OK" in proc.stdout

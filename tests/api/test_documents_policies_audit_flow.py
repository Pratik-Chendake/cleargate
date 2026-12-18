"""API integration tests for documents, policies, audit hash-chain, billing, and dev bridge."""

from __future__ import annotations

import hashlib
import uuid

from fastapi.testclient import TestClient

from tests.api.conftest import register_login_and_create_org


def _minimal_pdf_bytes() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n"
        b"2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n"
        b"3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>endobj\n"
        b"xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n"
        b"0000000058 00000 n \n0000000115 00000 n \n"
        b"trailer<< /Size 4 /Root 1 0 R >>\nstartxref\n190\n%%EOF\n"
    )


def test_document_upload_finalize_review_sanitize_audit_and_delete(client: TestClient) -> None:
    ctx = register_login_and_create_org(client)
    headers = ctx["headers"]

    # 1. Create immutable privacy policy
    r_pol = client.post(
        "/api/v1/policies",
        json={
            "name": "India DPDP Strict QA",
            "compliance_profile": "INDIA_DPDP",
            "default_action": "REDACT",
            "rules": [
                {"entity_type": "AADHAAR", "action": "MASK_LAST4", "min_confidence": 0.5},
                {"entity_type": "PAN", "action": "REDACT", "min_confidence": 0.8},
            ],
        },
        headers=headers,
    )
    assert r_pol.status_code == 201, r_pol.text
    policy_id = r_pol.json()["id"]

    # Invalid policy (AADHAAR + PSEUDONYMIZE or unsafe ReDoS regex) must be rejected 422
    r_bad_pol = client.post(
        "/api/v1/policies",
        json={
            "name": "Bad Aadhaar Policy",
            "rules": [{"entity_type": "AADHAAR", "action": "PSEUDONYMIZE"}],
        },
        headers=headers,
    )
    assert r_bad_pol.status_code == 422

    # 2. Upload init with Idempotency-Key
    pdf_bytes = _minimal_pdf_bytes()
    sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
    idem_upload = str(uuid.uuid4())
    r_up1 = client.post(
        "/api/v1/documents/uploads",
        json={
            "filename": "synthetic_kyc.pdf",
            "mime_type": "application/pdf",
            "byte_size": len(pdf_bytes),
            "sha256_hex": sha256_hex,
            "page_count_estimate": 1,
        },
        headers={**headers, "Idempotency-Key": idem_upload},
    )
    assert r_up1.status_code == 201, r_up1.text
    up_data = r_up1.json()
    doc_id = up_data["doc_id"]

    # Idempotent replay returns same doc_id
    r_up2 = client.post(
        "/api/v1/documents/uploads",
        json={
            "filename": "synthetic_kyc.pdf",
            "mime_type": "application/pdf",
            "byte_size": len(pdf_bytes),
            "sha256_hex": sha256_hex,
            "page_count_estimate": 1,
        },
        headers={**headers, "Idempotency-Key": idem_upload},
    )
    assert r_up2.status_code == 201
    assert r_up2.json()["doc_id"] == doc_id

    # 3. PUT bytes to dev-bridge pre-signed URL
    upload_path = up_data["upload_url"]
    r_put = client.put(
        upload_path,
        content=pdf_bytes,
        headers=up_data["headers"],
    )
    assert r_put.status_code == 200, r_put.text

    # 4. Finalize upload
    r_fin = client.post(
        f"/api/v1/documents/{doc_id}/finalize",
        json={"page_count": 1},
        headers=headers,
    )
    assert r_fin.status_code == 202, r_fin.text

    # 5. Simulate worker extraction callback (zero raw PII)
    r_cb = client.post(
        f"/api/v1/dev-bridge/jobs/extraction/{ctx['org_id']}/{doc_id}",
        json={
            "doc_category": "kyc_packet",
            "entities": [
                {
                    "id": str(uuid.uuid4()),
                    "entity_type": "AADHAAR",
                    "detector_source": "tier0_aadhaar_verhoeff",
                    "confidence": 0.96,
                    "page_number": 1,
                    "bbox": {"x0": 0.1, "y0": 0.2, "x1": 0.4, "y1": 0.25},
                    "masked_preview": "XXXX XXXX 1234",
                    "recommended_action": "MASK_LAST4",
                    "user_action_override": None,
                    "requires_human_attention": False,
                }
            ],
        },
    )
    assert r_cb.status_code == 200, r_cb.text

    # 6. List entities + add/delete manual box + preview URL
    r_ents = client.get(f"/api/v1/documents/{doc_id}/entities", headers=headers)
    assert r_ents.status_code == 200
    assert len(r_ents.json()["items"]) == 1
    assert r_ents.json()["items"][0]["masked_preview"] == "XXXX XXXX 1234"

    r_box = client.post(
        f"/api/v1/documents/{doc_id}/manual-boxes",
        json={"page_number": 1, "bbox": {"x0": 0.5, "y0": 0.5, "x1": 0.8, "y1": 0.6}},
        headers=headers,
    )
    assert r_box.status_code == 201, r_box.text
    box_id = r_box.json()["id"]
    assert client.delete(f"/api/v1/documents/{doc_id}/manual-boxes/{box_id}", headers=headers).status_code == 204

    # 7. Enqueue sanitization
    r_san = client.post(
        f"/api/v1/documents/{doc_id}/sanitize",
        json={
            "policy_id": policy_id,
            "output_format": "pdf",
            "aadhaar_mode": "mask_last4",
            "burn_labels": True,
            "include_certificate": True,
        },
        headers={**headers, "Idempotency-Key": str(uuid.uuid4())},
    )
    assert r_san.status_code == 202, r_san.text
    op_id = r_san.json()["op_id"]

    r_stat = client.get(f"/api/v1/documents/{doc_id}/sanitizations/{op_id}", headers=headers)
    assert r_stat.status_code == 200

    # 8. List documents + audit events + billing usage + hard delete
    r_list = client.get("/api/v1/documents?limit=10", headers=headers)
    assert r_list.status_code == 200
    assert any(item["id"] == doc_id for item in r_list.json()["items"])

    r_audit = client.get("/api/v1/audit/events", headers=headers)
    assert r_audit.status_code == 200
    assert len(r_audit.json()["items"]) >= 2

    r_usage = client.get("/api/v1/billing/usage", headers=headers)
    assert r_usage.status_code == 200

    r_del = client.delete(f"/api/v1/documents/{doc_id}", headers=headers)
    assert r_del.status_code == 204
    assert client.get(f"/api/v1/documents/{doc_id}", headers=headers).status_code == 404

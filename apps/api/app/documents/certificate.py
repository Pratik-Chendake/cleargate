"""SanitizationCertificate JSON & PDF builder (ReportLab primary + pure-Python PDF fallback)."""

from __future__ import annotations

import hashlib
import io
import json
import uuid
from datetime import UTC, datetime
from uuid import UUID

from app.documents.schemas import (
    OutputFormat,
    SanitizationCertificate,
    VerificationReportSchema,
)

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas as reportlab_canvas

    _HAS_REPORTLAB = True
except ImportError:  # pragma: no cover - optional when reportlab isn't installed
    A4 = (595.27, 841.89)
    reportlab_canvas = None
    _HAS_REPORTLAB = False


def build_sanitization_certificate(
    *,
    organization_id: UUID,
    document_id: UUID,
    operation_id: UUID,
    policy_id: str,
    policy_name: str,
    policy_version: int,
    compliance_profile: str,
    source_sha256: str,
    output_sha256: str,
    output_format: OutputFormat,
    pages_rasterized: list[int],
    entity_counts: dict[str, int],
    manual_boxes_count: int,
    verification: VerificationReportSchema,
    residency_region: str = "IN-BLR1",
) -> SanitizationCertificate:
    """Build a deterministic, zero-PII SanitizationCertificate with SHA-256 integrity seal."""
    certificate_id = uuid.uuid4()
    issued_at = datetime.now(UTC)

    seal_payload = {
        "schema_version": "1.0",
        "certificate_id": str(certificate_id),
        "organization_id": str(organization_id),
        "document_id": str(document_id),
        "operation_id": str(operation_id),
        "policy_id": policy_id,
        "policy_name": policy_name,
        "policy_version": policy_version,
        "compliance_profile": compliance_profile,
        "source_sha256": source_sha256,
        "output_sha256": output_sha256,
        "output_format": output_format,
        "pages_rasterized": sorted(pages_rasterized),
        "entity_counts": dict(sorted(entity_counts.items())),
        "manual_boxes_count": manual_boxes_count,
        "verification": verification.model_dump(mode="json"),
        "residency_region": residency_region,
        "issued_at": issued_at.isoformat(),
    }
    canonical = json.dumps(seal_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    cert_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return SanitizationCertificate(
        certificate_id=certificate_id,
        organization_id=organization_id,
        document_id=document_id,
        operation_id=operation_id,
        policy_id=policy_id,
        policy_name=policy_name,
        policy_version=policy_version,
        compliance_profile=compliance_profile,
        source_sha256=source_sha256,
        output_sha256=output_sha256,
        output_format=output_format,
        pages_rasterized=sorted(pages_rasterized),
        entity_counts=dict(sorted(entity_counts.items())),
        manual_boxes_count=manual_boxes_count,
        verification=verification,
        residency_region=residency_region,
        issued_at=issued_at,
        certificate_sha256=cert_sha256,
    )


def _certificate_lines(cert: SanitizationCertificate) -> list[str]:
    counts_summary = ", ".join(f"{k}={v}" for k, v in cert.entity_counts.items()) or "none"
    return [
        "FORENSIC SANITIZATION CERTIFICATE (ZERO-PII)",
        f"Certificate ID:      {cert.certificate_id}",
        f"Organization ID:     {cert.organization_id}",
        f"Document ID:         {cert.document_id}",
        f"Operation ID:        {cert.operation_id}",
        f"Issued At (UTC):     {cert.issued_at.isoformat()}",
        f"Residency Region:    {cert.residency_region}",
        f"Policy:              {cert.policy_name} (v{cert.policy_version}, {cert.compliance_profile})",
        f"Output Format:       {cert.output_format.upper()}",
        f"Source SHA-256:      {cert.source_sha256}",
        f"Output SHA-256:      {cert.output_sha256}",
        f"Pages Rasterized:    {cert.pages_rasterized or 'N/A'}",
        f"Redacted Counts:     {counts_summary}",
        f"Manual Boxes:        {cert.manual_boxes_count}",
        f"Verification Passed: {cert.verification.passed}",
        f"Metadata Stripped:   {cert.verification.metadata_stripped}",
        f"Hidden Stripped:     {cert.verification.hidden_layers_stripped}",
        f"OCR Recheck Passed:  {cert.verification.ocr_recheck_passed}",
        f"Residual Matches:    {cert.verification.residual_matches}",
        f"Certificate SHA-256: {cert.certificate_sha256}",
    ]


def render_certificate_pdf(cert: SanitizationCertificate) -> bytes:
    """Render a zero-PII SanitizationCertificate to PDF bytes (ReportLab or pure-Python PDF 1.4)."""
    lines = _certificate_lines(cert)
    if _HAS_REPORTLAB and reportlab_canvas is not None:
        buf = io.BytesIO()
        c = reportlab_canvas.Canvas(buf, pagesize=A4)
        c.setTitle(f"Sanitization Certificate {cert.certificate_id}")
        _width, height = A4
        y = height - 60
        c.setFont("Helvetica-Bold", 14)
        c.drawString(48, y, lines[0])
        y -= 28
        c.setFont("Courier", 9)
        for line in lines[1:]:
            c.drawString(48, y, line[:96])
            y -= 16
            if y < 60:
                c.showPage()
                c.setFont("Courier", 9)
                y = height - 60
        c.save()
        return buf.getvalue()

    return _render_minimal_pdf_14(lines)


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _render_minimal_pdf_14(lines: list[str]) -> bytes:
    """Pure-Python valid PDF 1.4 generator requiring zero native C extensions."""
    stream_cmds = ["BT", "/F1 10 Tf", "48 780 Td", "15 TL"]
    for idx, line in enumerate(lines):
        escaped = _escape_pdf_text(line)
        if idx == 0:
            stream_cmds.append(f"({escaped}) Tj")
        else:
            stream_cmds.append(f"T* ({escaped}) Tj")
    stream_cmds.append("ET")
    content_bytes = "\n".join(stream_cmds).encode("ascii", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii")
            + content_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)

    xref_offset = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return buf.getvalue()

#!/usr/bin/env python3
"""Deterministic synthetic golden corpus generator for ClearGate QA & benchmarks.

Generates a configurable corpus (default 100-doc spike, or 300-doc golden corpus)
across 6 document archetypes with 100% synthetic, zero-real-PII fixtures:
  1. gst_invoice      (digital PDF + JPEG q=45 blurred/tilted WhatsApp scans + 12-digit UTR look-alikes)
  2. kyc_packet       (Verhoeff-valid synthetic e-Aadhaar / PAN / IFSC / UPI / mobile)
  3. multi_column_cv  (2-column PDF & DOCX layouts)
  4. hidden_leak_doc  (tracked-changes/commented DOCX & JS/XMP/Annot-embedded PDFs)
  5. tabular_risk     (hidden & veryHidden sheet XLSX & OWASP formula-injection CSVs)
  6. negative_control (25% zero-PII documents with safe numeric look-alikes)

Constraints:
  - Standalone clean-room implementation.
  - NEVER imports PyMuPDF (fitz), LiteLLM, or llm-guard.
  - 100% byte-for-byte deterministic given --seed and --count.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as _dt
import hashlib
import io
import json
import random
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import openpyxl
from lxml import etree
from openpyxl.comments import Comment
from openpyxl.workbook.defined_name import DefinedName
from PIL import Image, ImageDraw, ImageFilter, ImageFont

# ---------------------------------------------------------------------------
# Deterministic Indian synthetic identifier math (Verhoeff D5, GSTIN mod-36, Luhn)
# ---------------------------------------------------------------------------

VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
GST_STATE_CODES = (
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
    "11", "12", "13", "14", "15", "16", "17", "18", "19", "20",
    "21", "22", "23", "24", "27", "29", "30", "32", "33", "36", "37",
)
PAN_TAXPAYER_CODES = ("P", "C", "H", "F", "A", "T", "B", "L", "J", "G")
DEVANAGARI_DIGITS = str.maketrans("0123456789", "०१२३४५६७८९")

FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)
FIXED_ISO_TS = "2026-01-01T00:00:00Z"


def verhoeff_check_digit(base_digits: str) -> str:
    """Compute Verhoeff D5 check digit for a numeric string."""
    c = 0
    for i, ch in enumerate(reversed(base_digits)):
        c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(VERHOEFF_INV[c])


def verhoeff_is_valid(digits: str) -> bool:
    """Return True if digits passes Verhoeff D5 checksum."""
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_check_digit(base_digits: str) -> str:
    """Compute Luhn check digit for a numeric prefix."""
    total = 0
    for idx, ch in enumerate(reversed(base_digits)):
        d = int(ch)
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def gstin_check_char(first14: str) -> str:
    """Compute official GSTIN mod-36 check character for the first 14 chars."""
    total = 0
    for idx, ch in enumerate(first14):
        code = GSTIN_ALPHABET.index(ch)
        factor = 1 if idx % 2 == 0 else 2
        prod = code * factor
        total += (prod // 36) + (prod % 36)
    return GSTIN_ALPHABET[(36 - (total % 36)) % 36]


class SyntheticIdentityFactory:
    """Deterministic generator for 100% synthetic Indian PII and non-PII look-alikes."""

    FIRST_NAMES = (
        "Aarav", "Diya", "Rohan", "Ananya", "Vikram", "Meera", "Karthik",
        "Sneha", "Siddharth", "Kavya", "Nikhil", "Pooja", "Arjun", "Neha",
    )
    LAST_NAMES = (
        "Testuser", "Samplewala", "Synthrao", "Demokumar", "Mocksharma",
        "Qaikar", "Fixturepatel", "Evalnair", "Benchverma", "Cleartest",
    )
    COMPANIES = (
        "Apex Synthetic Solutions Pvt Ltd",
        "Deccan Mock Logistics LLP",
        "Kaveri Demo Textiles Pvt Ltd",
        "Indus Testworks Systems LLP",
        "Sahyadri Fixture Agro Pvt Ltd",
        "Narmada Sample Engineering Pvt Ltd",
    )
    CITIES = (
        ("Bengaluru", "560001", "29"),
        ("Mumbai", "400001", "27"),
        ("Pune", "411001", "27"),
        ("Chennai", "600001", "33"),
        ("Hyderabad", "500001", "36"),
        ("New Delhi", "110001", "07"),
    )
    BANK_CODES = ("SYNB", "TEST", "MOCK", "DEMO", "SBIN", "HDFC")
    UPI_HANDLES = ("okicici", "oksbi", "okaxis", "ybl", "paytm", "upi")

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def person_name(self) -> str:
        return f"{self.rng.choice(self.FIRST_NAMES)} {self.rng.choice(self.LAST_NAMES)}"

    def company_name(self) -> str:
        return self.rng.choice(self.COMPANIES)

    def city_pin_state(self) -> tuple[str, str, str]:
        return self.rng.choice(self.CITIES)

    def aadhaar(self, formatted: bool = True) -> tuple[str, str]:
        """Generate Verhoeff-valid 12-digit synthetic Aadhaar starting 2-9."""
        first = str(self.rng.randint(2, 9))
        rest = "".join(str(self.rng.randint(0, 9)) for _ in range(10))
        base = first + rest
        full = base + verhoeff_check_digit(base)
        assert len(full) == 12 and verhoeff_is_valid(full)
        display = f"{full[0:4]} {full[4:8]} {full[8:12]}" if formatted else full
        masked = f"XXXX XXXX {full[8:12]}"
        return display, masked

    def fake_utr_lookalike(self) -> str:
        """Generate 12-digit UTR/reference look-alike starting 2-9 that FAILS Verhoeff."""
        first = str(self.rng.randint(2, 9))
        rest = "".join(str(self.rng.randint(0, 9)) for _ in range(10))
        base = first + rest
        valid_cd = int(verhoeff_check_digit(base))
        invalid_cd = (valid_cd + self.rng.randint(1, 9)) % 10
        num = base + str(invalid_cd)
        assert not verhoeff_is_valid(num)
        return num

    def pan(self, taxpayer_code: str | None = None) -> str:
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        p1 = "".join(self.rng.choice(letters) for _ in range(3))
        p4 = taxpayer_code or self.rng.choice(PAN_TAXPAYER_CODES)
        p5 = self.rng.choice(letters)
        digits = f"{self.rng.randint(1, 9999):04d}"
        p10 = self.rng.choice(letters)
        return f"{p1}{p4}{p5}{digits}{p10}"

    def gstin(self, state_code: str | None = None, pan_val: str | None = None) -> str:
        sc = state_code or self.rng.choice(GST_STATE_CODES)
        pan_part = pan_val or self.pan("C")
        entity_num = str(self.rng.randint(1, 9))
        first14 = f"{sc}{pan_part}{entity_num}Z"
        return first14 + gstin_check_char(first14)

    def ifsc(self) -> str:
        bank = self.rng.choice(self.BANK_CODES)
        branch = f"{self.rng.randint(100, 999999):06d}"
        return f"{bank}0{branch}"

    def upi(self, tag: str | None = None) -> str:
        prefix = (tag or f"synth{self.rng.randint(100, 9999)}").lower()
        prefix = re.sub(r"[^a-z0-9._-]", "", prefix)
        handle = self.rng.choice(self.UPI_HANDLES)
        return f"{prefix}@{handle}"

    def mobile(self, style: str = "intl") -> str:
        # Synthetic reserved-like 90001xxxxx range to avoid real subscriber numbers
        core = f"9000{self.rng.randint(100000, 999999)}"
        if style == "intl":
            return f"+91 {core[:5]} {core[5:]}"
        if style == "zero":
            return f"0{core}"
        if style == "devanagari":
            return core.translate(DEVANAGARI_DIGITS)
        return core

    def email(self, name_hint: str | None = None) -> str:
        local = re.sub(r"[^a-z0-9]+", ".", (name_hint or f"user{self.rng.randint(10, 999)}").lower()).strip(".")
        domain = self.rng.choice(("example.com", "synthetic-test.in", "qa-fixture.example"))
        return f"{local}.{self.rng.randint(10, 99)}@{domain}"

    def credit_card(self) -> str:
        prefix = self.rng.choice(("400000", "510000"))
        body = prefix + "".join(str(self.rng.randint(0, 9)) for _ in range(9))
        full = body + luhn_check_digit(body)
        return f"{full[0:4]} {full[4:8]} {full[8:12]} {full[12:16]}"

    def fake_api_key(self) -> str:
        hex_part = "".join(self.rng.choice("0123456789abcdef") for _ in range(24))
        return f"sk_test_synth{hex_part}"

    def fake_jwt(self) -> str:
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(
            f'{{"sub":"synth-{self.rng.randint(100,999)}","iss":"cleargate-test"}}'.encode()
        ).decode().rstrip("=")
        sig = "".join(self.rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") for _ in range(32))
        return f"{hdr}.{pay}.{sig}"


# ---------------------------------------------------------------------------
# Pure-Python Deterministic PDF Builder (zero PyMuPDF / zero external tools)
# ---------------------------------------------------------------------------

def _pdf_escape(text: str) -> str:
    """Escape literal PDF string text (ASCII/Latin-1 safe)."""
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


@dataclass
class PdfDrawOp:
    text: str
    x: float
    y: float
    size: int = 10
    bold: bool = False


class MinimalPdfBuilder:
    """Deterministic pure-Python PDF 1.4 writer supporting text, JPEG scans, JS, XMP, and Annots."""

    PAGE_W = 595.28
    PAGE_H = 841.89

    def __init__(self, doc_seed_id: str) -> None:
        self.doc_seed_id = doc_seed_id
        self.pages: list[dict[str, Any]] = []
        self.info: dict[str, str] = {}
        self.xmp_xml: str | None = None
        self.javascript: str | None = None
        self.open_action_js: str | None = None
        self.outlines: list[str] = []
        self.ocg_hidden_text: list[str] = []

    def add_text_page(self, ops: list[PdfDrawOp], annots: list[dict[str, Any]] | None = None) -> None:
        self.pages.append({"kind": "text", "ops": ops, "annots": annots or []})

    def add_jpeg_page(self, jpeg_bytes: bytes, width: int, height: int) -> None:
        self.pages.append({
            "kind": "jpeg",
            "jpeg": jpeg_bytes,
            "img_w": width,
            "img_h": height,
            "annots": [],
        })

    def build(self) -> bytes:
        objects: list[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        font_regular_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        # Reserve catalog (id 3) and pages (id 4) placeholders
        catalog_id = add_obj(b"")
        pages_id = add_obj(b"")

        page_ids: list[int] = []

        for page in self.pages:
            annot_ids: list[int] = []
            for annot in page["annots"]:
                rect = annot.get("rect", [50, 750, 250, 770])
                contents = _pdf_escape(annot["contents"])
                author = _pdf_escape(annot.get("author", "SyntheticReviewer"))
                annot_body = (
                    f"<< /Type /Annot /Subtype /Text /Rect [{rect[0]} {rect[1]} {rect[2]} {rect[3]}] "
                    f"/Contents ({contents}) /T ({author}) >>"
                ).encode("latin-1")
                annot_ids.append(add_obj(annot_body))

            if page["kind"] == "text":
                stream_lines = ["BT"]
                for op in page["ops"]:
                    font_ref = "/F2" if op.bold else "/F1"
                    stream_lines.append(f"{font_ref} {op.size} Tf 1 0 0 1 {op.x:.2f} {op.y:.2f} Tm ({_pdf_escape(op.text)}) Tj")
                stream_lines.append("ET")
                if self.ocg_hidden_text:
                    stream_lines.append("/OC /OC1 BDC BT")
                    for idx, line in enumerate(self.ocg_hidden_text):
                        stream_lines.append(f"/F1 9 Tf 1 0 0 1 50 {120 - idx * 14} Tm ({_pdf_escape(line)}) Tj")
                    stream_lines.append("ET EMC")
                stream_bytes = ("\n".join(stream_lines) + "\n").encode("latin-1")
                content_id = add_obj(
                    f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
                    + stream_bytes
                    + b"\nendstream"
                )
                res = f"<< /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R >> >>"
                annot_entry = f" /Annots [{' '.join(f'{aid} 0 R' for aid in annot_ids)}]" if annot_ids else ""
                page_body = (
                    f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {self.PAGE_W:.2f} {self.PAGE_H:.2f}] "
                    f"/Resources {res} /Contents {content_id} 0 R{annot_entry} >>"
                ).encode("latin-1")
                page_ids.append(add_obj(page_body))
            else:
                jpg = page["jpeg"]
                img_w = page["img_w"]
                img_h = page["img_h"]
                img_header = (
                    f"<< /Type /XObject /Subtype /Image /Width {img_w} /Height {img_h} "
                    f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {len(jpg)} >>\nstream\n"
                ).encode("latin-1")
                img_id = add_obj(img_header + jpg + b"\nendstream")
                content_bytes = f"q\n{self.PAGE_W:.2f} 0 0 {self.PAGE_H:.2f} 0 0 cm\n/Im1 Do\nQ\n".encode("latin-1")
                content_id = add_obj(
                    f"<< /Length {len(content_bytes)} >>\nstream\n".encode("latin-1")
                    + content_bytes
                    + b"\nendstream"
                )
                res = f"<< /XObject << /Im1 {img_id} 0 R >> >>"
                page_body = (
                    f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {self.PAGE_W:.2f} {self.PAGE_H:.2f}] "
                    f"/Resources {res} /Contents {content_id} 0 R >>"
                ).encode("latin-1")
                page_ids.append(add_obj(page_body))

        extra_catalog_parts: list[str] = []

        if self.xmp_xml:
            xmp_bytes = self.xmp_xml.encode("utf-8")
            xmp_id = add_obj(
                f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_bytes)} >>\nstream\n".encode("latin-1")
                + xmp_bytes
                + b"\nendstream"
            )
            extra_catalog_parts.append(f"/Metadata {xmp_id} 0 R")

        if self.javascript or self.open_action_js:
            js_code = self.open_action_js or self.javascript or ""
            js_action_id = add_obj(
                f"<< /S /JavaScript /JS ({_pdf_escape(js_code)}) >>".encode("latin-1")
            )
            names_id = add_obj(
                f"<< /JavaScript << /Names [(InitScript) {js_action_id} 0 R] >> >>".encode("latin-1")
            )
            extra_catalog_parts.append(f"/Names {names_id} 0 R")
            extra_catalog_parts.append(f"/OpenAction {js_action_id} 0 R")
            extra_catalog_parts.append(f"/AA << /WC {js_action_id} 0 R >>")

        if self.outlines:
            outline_item_ids: list[int] = []
            for title in self.outlines:
                item_id = add_obj(b"")
                outline_item_ids.append(item_id)
            root_body = (
                f"<< /Type /Outlines /First {outline_item_ids[0]} 0 R /Last {outline_item_ids[-1]} 0 R /Count {len(outline_item_ids)} >>"
            ).encode("latin-1")
            # Insert root object after items? Better allocate root first
            root_id = add_obj(root_body)
            for idx, title in enumerate(self.outlines):
                item_id = outline_item_ids[idx]
                prev_part = f" /Prev {outline_item_ids[idx-1]} 0 R" if idx > 0 else ""
                next_part = f" /Next {outline_item_ids[idx+1]} 0 R" if idx + 1 < len(outline_item_ids) else ""
                dest = f"[{page_ids[0]} 0 R /Fit]"
                objects[item_id - 1] = (
                    f"<< /Title ({_pdf_escape(title)}) /Parent {root_id} 0 R /Dest {dest}{prev_part}{next_part} >>"
                ).encode("latin-1")
            extra_catalog_parts.append(f"/Outlines {root_id} 0 R")

        if self.ocg_hidden_text:
            ocg_id = add_obj(b"<< /Type /OCG /Name (HiddenComplianceLayer) >>")
            extra_catalog_parts.append(
                f"/OCProperties << /OCGs [{ocg_id} 0 R] /D << /BaseState /OFF /OFF [{ocg_id} 0 R] >> >>"
            )

        info_id: int | None = None
        if self.info:
            kv = " ".join(f"/{k} ({_pdf_escape(v)})" for k, v in self.info.items())
            info_id = add_obj(f"<< {kv} >>".encode("latin-1"))

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("latin-1")
        extra_str = (" " + " ".join(extra_catalog_parts)) if extra_catalog_parts else ""
        objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R{extra_str} >>".encode("latin-1")

        # Serialize PDF with exact deterministic byte offsets
        buf = io.BytesIO()
        buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, body in enumerate(objects, start=1):
            offsets.append(buf.tell())
            buf.write(f"{idx} 0 obj\n".encode("latin-1"))
            buf.write(body)
            buf.write(b"\nendobj\n")

        xref_offset = buf.tell()
        buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
        buf.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))

        doc_hex = hashlib.md5(self.doc_seed_id.encode("utf-8")).hexdigest()
        info_part = f" /Info {info_id} 0 R" if info_id else ""
        buf.write(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R{info_part} "
                f"/ID [<{doc_hex}> <{doc_hex}>] >>\nstartxref\n{xref_offset}\n%%EOF\n"
            ).encode("latin-1")
        )
        return buf.getvalue()


# ---------------------------------------------------------------------------
# Deterministic ZIP / DOCX / XLSX helpers
# ---------------------------------------------------------------------------

def _write_deterministic_zip(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in sorted(entries, key=lambda item: item[0]):
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
    return buf.getvalue()


def _normalize_xlsx_zip(raw_bytes: bytes) -> bytes:
    """Rewrite openpyxl ZIP entries with fixed timestamps & sorted entries for determinism."""
    entries: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin:
        for name in zin.namelist():
            data = zin.read(name)
            if name == "docProps/core.xml":
                text = data.decode("utf-8", errors="replace")
                text = re.sub(
                    r"(<dcterms:(?:created|modified)[^>]*>)[^<]+(</dcterms:(?:created|modified)>)",
                    rf"\g<1>{FIXED_ISO_TS}\g<2>",
                    text,
                )
                data = text.encode("utf-8")
            entries.append((name, data))
    return _write_deterministic_zip(entries)


def build_docx_bytes(
    *,
    body_paragraphs: list[str],
    insertions: list[str] | None = None,
    deletions: list[str] | None = None,
    comments: list[tuple[str, str]] | None = None,
    header_text: str | None = None,
    footer_text: str | None = None,
    core_author: str | None = None,
    custom_props: dict[str, str] | None = None,
    include_rsid: bool = True,
) -> bytes:
    """Build deterministic OOXML DOCX with optional tracked changes, comments, and metadata."""
    w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    cp_ns = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    dc_ns = "http://purl.org/dc/elements/1.1/"
    dcterms_ns = "http://purl.org/dc/terms/"

    def w(tag: str) -> str:
        return f"{{{w_ns}}}{tag}"

    doc_el = etree.Element(w("document"), nsmap={"w": w_ns, "r": r_ns})
    body_el = etree.SubElement(doc_el, w("body"))

    rsid_counter = 1001
    for p_text in body_paragraphs:
        p = etree.SubElement(body_el, w("p"))
        if include_rsid:
            p.set(w("rsidR"), f"00{rsid_counter:06X}")
            p.set(w("rsidP"), f"00{rsid_counter + 1:06X}")
            rsid_counter += 2
        r = etree.SubElement(p, w("r"))
        t = etree.SubElement(r, w("t"))
        t.text = p_text

    for idx, ins_text in enumerate(insertions or [], start=1):
        p = etree.SubElement(body_el, w("p"))
        ins = etree.SubElement(p, w("ins"))
        ins.set(w("id"), str(idx))
        ins.set(w("author"), core_author or "SyntheticEditor")
        ins.set(w("date"), FIXED_ISO_TS)
        r = etree.SubElement(ins, w("r"))
        t = etree.SubElement(r, w("t"))
        t.text = ins_text

    for idx, del_text in enumerate(deletions or [], start=100):
        p = etree.SubElement(body_el, w("p"))
        if include_rsid:
            p.set(w("rsidDel"), f"00{rsid_counter:06X}")
            rsid_counter += 1
        d = etree.SubElement(p, w("del"))
        d.set(w("id"), str(idx))
        d.set(w("author"), core_author or "SyntheticEditor")
        d.set(w("date"), FIXED_ISO_TS)
        r = etree.SubElement(d, w("r"))
        dt = etree.SubElement(r, w("delText"))
        dt.text = del_text

    if comments:
        p = etree.SubElement(body_el, w("p"))
        for cid, (c_author, c_text) in enumerate(comments):
            crs = etree.SubElement(p, w("commentRangeStart"))
            crs.set(w("id"), str(cid))
            r = etree.SubElement(p, w("r"))
            t = etree.SubElement(r, w("t"))
            t.text = " [Annotated Segment]"
            cre = etree.SubElement(p, w("commentRangeEnd"))
            cre.set(w("id"), str(cid))
            cr_run = etree.SubElement(p, w("r"))
            cref = etree.SubElement(cr_run, w("commentReference"))
            cref.set(w("id"), str(cid))

    sect_pr = etree.SubElement(body_el, w("sectPr"))
    if header_text:
        href = etree.SubElement(sect_pr, w("headerReference"))
        href.set(w("type"), "default")
        href.set(f"{{{r_ns}}}id", "rIdHdr1")
    if footer_text:
        fref = etree.SubElement(sect_pr, w("footerReference"))
        fref.set(w("type"), "default")
        fref.set(f"{{{r_ns}}}id", "rIdFtr1")

    entries: list[tuple[str, bytes]] = []

    # [Content_Types].xml
    ct_root = etree.Element("Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types")
    for ext, ctype in (
        ("rels", "application/vnd.openxmlformats-package.relationships+xml"),
        ("xml", "application/xml"),
    ):
        el = etree.SubElement(ct_root, "Default")
        el.set("Extension", ext)
        el.set("ContentType", ctype)

    overrides = [
        ("/word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"),
        ("/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml"),
    ]
    if comments:
        overrides.append(("/word/comments.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"))
    if header_text:
        overrides.append(("/word/header1.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"))
    if footer_text:
        overrides.append(("/word/footer1.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"))
    if custom_props:
        overrides.append(("/docProps/custom.xml", "application/vnd.openxmlformats-officedocument.custom-properties+xml"))

    for part, ctype in overrides:
        ov = etree.SubElement(ct_root, "Override")
        ov.set("PartName", part)
        ov.set("ContentType", ctype)
    entries.append(("[Content_Types].xml", etree.tostring(ct_root, xml_declaration=True, encoding="UTF-8")))

    # _rels/.rels
    pkg_rels = etree.Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    rel_items = [
        ("rId1", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", "word/document.xml"),
        ("rId2", "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties", "docProps/core.xml"),
    ]
    if custom_props:
        rel_items.append(
            ("rId3", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties", "docProps/custom.xml")
        )
    for rid, rtype, target in rel_items:
        rel = etree.SubElement(pkg_rels, "Relationship")
        rel.set("Id", rid)
        rel.set("Type", rtype)
        rel.set("Target", target)
    entries.append(("_rels/.rels", etree.tostring(pkg_rels, xml_declaration=True, encoding="UTF-8")))

    # word/_rels/document.xml.rels
    doc_rels = etree.Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    if comments:
        rel = etree.SubElement(doc_rels, "Relationship")
        rel.set("Id", "rIdComments")
        rel.set("Type", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments")
        rel.set("Target", "comments.xml")
    if header_text:
        rel = etree.SubElement(doc_rels, "Relationship")
        rel.set("Id", "rIdHdr1")
        rel.set("Type", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header")
        rel.set("Target", "header1.xml")
    if footer_text:
        rel = etree.SubElement(doc_rels, "Relationship")
        rel.set("Id", "rIdFtr1")
        rel.set("Type", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer")
        rel.set("Target", "footer1.xml")
    entries.append(("word/_rels/document.xml.rels", etree.tostring(doc_rels, xml_declaration=True, encoding="UTF-8")))

    entries.append(("word/document.xml", etree.tostring(doc_el, xml_declaration=True, encoding="UTF-8")))

    if comments:
        comments_root = etree.Element(w("comments"), nsmap={"w": w_ns})
        for cid, (c_author, c_text) in enumerate(comments):
            c_el = etree.SubElement(comments_root, w("comment"))
            c_el.set(w("id"), str(cid))
            c_el.set(w("author"), c_author)
            c_el.set(w("date"), FIXED_ISO_TS)
            cp = etree.SubElement(c_el, w("p"))
            cr = etree.SubElement(cp, w("r"))
            ct = etree.SubElement(cr, w("t"))
            ct.text = c_text
        entries.append(("word/comments.xml", etree.tostring(comments_root, xml_declaration=True, encoding="UTF-8")))

    if header_text:
        hdr_root = etree.Element(w("hdr"), nsmap={"w": w_ns})
        hp = etree.SubElement(hdr_root, w("p"))
        hr = etree.SubElement(hp, w("r"))
        ht = etree.SubElement(hr, w("t"))
        ht.text = header_text
        entries.append(("word/header1.xml", etree.tostring(hdr_root, xml_declaration=True, encoding="UTF-8")))

    if footer_text:
        ftr_root = etree.Element(w("ftr"), nsmap={"w": w_ns})
        fp = etree.SubElement(ftr_root, w("p"))
        fr = etree.SubElement(fp, w("r"))
        ft = etree.SubElement(fr, w("t"))
        ft.text = footer_text
        entries.append(("word/footer1.xml", etree.tostring(ftr_root, xml_declaration=True, encoding="UTF-8")))

    # docProps/core.xml
    core_root = etree.Element(
        f"{{{cp_ns}}}coreProperties",
        nsmap={"cp": cp_ns, "dc": dc_ns, "dcterms": dcterms_ns},
    )
    creator = etree.SubElement(core_root, f"{{{dc_ns}}}creator")
    creator.text = core_author or "Synthetic Author"
    title = etree.SubElement(core_root, f"{{{dc_ns}}}title")
    title.text = "Synthetic QA Fixture"
    created = etree.SubElement(core_root, f"{{{dcterms_ns}}}created")
    created.text = FIXED_ISO_TS
    entries.append(("docProps/core.xml", etree.tostring(core_root, xml_declaration=True, encoding="UTF-8")))

    if custom_props:
        cprop_ns = "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
        vt_ns = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"
        custom_root = etree.Element("Properties", xmlns=cprop_ns, nsmap={"vt": vt_ns})
        for pid, (k, v) in enumerate(custom_props.items(), start=2):
            prop = etree.SubElement(custom_root, "property")
            prop.set("fmtid", "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}")
            prop.set("pid", str(pid))
            prop.set("name", k)
            lp = etree.SubElement(prop, f"{{{vt_ns}}}lpwstr")
            lp.text = v
        entries.append(("docProps/custom.xml", etree.tostring(custom_root, xml_declaration=True, encoding="UTF-8")))

    return _write_deterministic_zip(entries)


# ---------------------------------------------------------------------------
# Simulated WhatsApp JPEG q=45 blurred / tilted scan renderer
# ---------------------------------------------------------------------------

def render_simulated_scan_jpeg(
    lines: list[str],
    rng: random.Random,
    *,
    title: str,
    quality: int = 45,
    blur_radius: float = 0.8,
) -> tuple[bytes, int, int]:
    """Render synthetic document lines onto an image with tilt, blur, noise, and JPEG q=45 compression."""
    w, h = 1240, 1754
    bg_tone = rng.randint(236, 248)
    img = Image.new("RGB", (w, h), (bg_tone, bg_tone - 2, bg_tone - 5))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=26)
    title_font = ImageFont.load_default(size=34)

    draw.rectangle([48, 48, w - 48, h - 48], outline=(80, 80, 85), width=2)
    draw.text((80, 85), title, fill=(15, 23, 42), font=title_font)
    draw.line([(80, 138), (w - 80, 138)], fill=(100, 116, 139), width=2)

    y = 175
    for line in lines:
        draw.text((82, y), line, fill=(20, 20, 25), font=font)
        y += 52

    # Deterministic subtle sensor noise (sparse speckles)
    for _ in range(350):
        nx = rng.randint(0, w - 1)
        ny = rng.randint(0, h - 1)
        shade = rng.randint(185, 230)
        img.putpixel((nx, ny), (shade, shade, shade))

    angle = rng.uniform(-2.2, 2.2)
    img = img.rotate(angle, resample=Image.Resampling.BICUBIC, fillcolor=(bg_tone, bg_tone - 2, bg_tone - 5))
    if blur_radius > 0:
        img = img.filter(ImageFilter.GaussianBlur(radius=blur_radius))

    out = io.BytesIO()
    img.save(out, format="JPEG", quality=quality, subsampling=2)
    return out.getvalue(), w, h


# ---------------------------------------------------------------------------
# Archetype Generators
# ---------------------------------------------------------------------------

@dataclass
class GeneratedDocRecord:
    doc_id: str
    archetype: str
    sub_type: str
    relative_path: str
    mime_type: str
    is_negative_control: bool
    expected_entities: list[dict[str, Any]] = field(default_factory=list)
    planted_lookalikes: list[dict[str, Any]] = field(default_factory=list)
    expected_hidden_layers: list[str] = field(default_factory=list)
    sha256: str = ""


def _ent(
    entity_type: str,
    value: str,
    location: str = "body",
    masked_expected: str | None = None,
) -> dict[str, Any]:
    return {
        "entity_type": entity_type,
        "value": value,
        "location": location,
        "masked_expected": masked_expected,
    }


def generate_gst_invoice(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    city, pin, state_code = idf.city_pin_state()
    seller_pan = idf.pan("C")
    seller_gstin = idf.gstin(state_code=state_code, pan_val=seller_pan)
    buyer_pan = idf.pan("F")
    buyer_gstin = idf.gstin(pan_val=buyer_pan)
    ifsc = idf.ifsc()
    upi = idf.upi(f"gstinv{idx:03d}")
    mobile = idf.mobile("intl")
    email = idf.email(f"billing{idx:03d}")
    utr_lookalike = idf.fake_utr_lookalike()
    company = idf.company_name()
    buyer_company = idf.company_name()

    lines = [
        f"TAX INVOICE (SYNTHETIC QA)  Invoice No: INV-2026-{idx:04d}",
        f"Date: 2026-12-18   Place of Supply: {city} ({state_code}) PIN {pin}",
        f"Supplier: {company}",
        f"Supplier GSTIN: {seller_gstin}",
        f"Supplier PAN: {seller_pan}",
        f"Recipient: {buyer_company}",
        f"Recipient GSTIN: {buyer_gstin}",
        f"Recipient PAN: {buyer_pan}",
        f"Contact Mobile: {mobile}  |  Billing Email: {email}",
        f"Settlement Bank IFSC: {ifsc}  |  UPI VPA: {upi}",
        f"IMPS / UTR Reference No: {utr_lookalike} (12-digit Bank UTR)",
        "HSN/SAC: 998314  Taxable Value: INR 42,500.00  IGST 18%: INR 7,650.00",
        "Grand Total: INR 50,150.00",
    ]

    mode = idx % 3
    if mode == 0:
        sub_type = "gst_digital_pdf"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        pdf = MinimalPdfBuilder(doc_id)
        ops = [PdfDrawOp("TAX INVOICE - DIGITAL", 50, 790, size=14, bold=True)]
        y = 755
        for line in lines:
            ops.append(PdfDrawOp(line, 50, y, size=10))
            y -= 24
        pdf.add_text_page(ops)
        content = pdf.build()
    elif mode == 1:
        sub_type = "gst_whatsapp_scan_jpg"
        rel = f"files/{doc_id}.jpg"
        mime = "image/jpeg"
        content, _, _ = render_simulated_scan_jpeg(
            lines, rng, title="TAX INVOICE (WHATSAPP SCAN q=45)", quality=45, blur_radius=0.85
        )
    else:
        sub_type = "gst_whatsapp_scan_pdf"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        jpg_bytes, img_w, img_h = render_simulated_scan_jpeg(
            lines, rng, title="TAX INVOICE (SCANNED PDF q=45)", quality=45, blur_radius=0.85
        )
        pdf = MinimalPdfBuilder(doc_id)
        pdf.add_jpeg_page(jpg_bytes, img_w, img_h)
        content = pdf.build()

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="gst_invoice",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=False,
        expected_entities=[
            _ent("GSTIN", seller_gstin),
            _ent("PAN", seller_pan),
            _ent("GSTIN", buyer_gstin),
            _ent("PAN", buyer_pan),
            _ent("IN_MOBILE", mobile),
            _ent("EMAIL", email),
            _ent("IFSC", ifsc),
            _ent("UPI_VPA", upi),
        ],
        planted_lookalikes=[
            {"lookalike_type": "UTR_12DIGIT", "value": utr_lookalike},
            {"lookalike_type": "PINCODE", "value": pin},
            {"lookalike_type": "HSN_SAC", "value": "998314"},
        ],
        expected_hidden_layers=[],
        sha256=hashlib.sha256(content).hexdigest(),
    )


def generate_kyc_packet(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    person = idf.person_name()
    aadhaar_disp, aadhaar_mask = idf.aadhaar(formatted=(idx % 2 == 0))
    pan = idf.pan("P")
    ifsc = idf.ifsc()
    upi = idf.upi(f"kyc{idx:03d}")
    mobile_style = "devanagari" if idx % 5 == 4 else ("zero" if idx % 3 == 1 else "intl")
    mobile = idf.mobile(mobile_style)
    email = idf.email(person)
    cc = idf.credit_card() if idx % 2 == 0 else None
    city, pin, _ = idf.city_pin_state()

    lines = [
        f"SYNTHETIC e-KYC VERIFICATION PACKET #{idx:04d}",
        f"Applicant Name: {person}",
        f"e-Aadhaar Number: {aadhaar_disp}",
        f"Permanent Account Number (PAN): {pan}",
        f"Registered Mobile: {mobile}",
        f"Email Address: {email}",
        f"Residential City: {city} - {pin}",
        f"Bank IFSC: {ifsc}  |  UPI Handle: {upi}",
    ]
    if cc:
        lines.append(f"Linked Test Card (Luhn): {cc}")

    if idx % 3 == 0:
        sub_type = "kyc_scan_jpg"
        rel = f"files/{doc_id}.jpg"
        mime = "image/jpeg"
        # Use ASCII transliteration notice for PIL default font if Devanagari mobile was selected
        render_lines = [
            line if mobile_style != "devanagari" or not line.startswith("Registered Mobile:") else f"Registered Mobile: {idf.mobile('intl')}"
            for line in lines
        ]
        if mobile_style == "devanagari":
            # Replace mobile entity with the ASCII one rendered into the JPEG so ground truth matches image
            mobile = render_lines[4].split("Registered Mobile: ")[1]
        content, _, _ = render_simulated_scan_jpeg(
            render_lines, rng, title="e-AADHAAR / PAN KYC SCAN", quality=50, blur_radius=0.6
        )
    else:
        sub_type = "kyc_digital_pdf"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        pdf = MinimalPdfBuilder(doc_id)
        # Note: standard Helvetica uses latin-1; for devanagari mobile test use TXT or UTF-8 when needed
        if mobile_style == "devanagari":
            sub_type = "kyc_utf8_txt"
            rel = f"files/{doc_id}.txt"
            mime = "text/plain"
            content = ("\n".join(lines) + "\n").encode("utf-8")
        else:
            ops = [PdfDrawOp("SYNTHETIC e-KYC PACKET", 50, 790, size=14, bold=True)]
            y = 750
            for line in lines:
                ops.append(PdfDrawOp(line, 50, y, size=10))
                y -= 26
            pdf.add_text_page(ops)
            content = pdf.build()

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    entities = [
        _ent("AADHAAR", aadhaar_disp, masked_expected=aadhaar_mask),
        _ent("PAN", pan),
        _ent("IN_MOBILE", mobile),
        _ent("EMAIL", email),
        _ent("IFSC", ifsc),
        _ent("UPI_VPA", upi),
    ]
    if cc:
        entities.append(_ent("CREDIT_CARD", cc))

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="kyc_packet",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=False,
        expected_entities=entities,
        planted_lookalikes=[{"lookalike_type": "PINCODE", "value": pin}],
        expected_hidden_layers=[],
        sha256=hashlib.sha256(content).hexdigest(),
    )


def generate_multi_column_cv(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    person = idf.person_name()
    mobile = idf.mobile("intl")
    email = idf.email(person)
    pan = idf.pan("P")
    city, pin, _ = idf.city_pin_state()
    aadhaar_disp, aadhaar_mask = idf.aadhaar(formatted=True)

    entities = [
        _ent("IN_MOBILE", mobile),
        _ent("EMAIL", email),
        _ent("PAN", pan),
    ]

    if idx % 3 == 2:
        sub_type = "cv_two_col_docx"
        rel = f"files/{doc_id}.docx"
        mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        body_paragraphs = [
            f"CURRICULUM VITAE - {person} (SYNTHETIC)",
            f"LEFT COLUMN | City: {city} ({pin}) | Mobile: {mobile} | Email: {email}",
            f"LEFT COLUMN | Tax ID (PAN): {pan} | Aadhaar Ref: {aadhaar_disp}",
            "RIGHT COLUMN | PROFESSIONAL SUMMARY: 8 years building distributed data pipelines and compliance systems.",
            "RIGHT COLUMN | EXPERIENCE: Principal Engineer at Synthetic Labs (2022-2026); Senior Engineer at Fixture Systems (2018-2022).",
            "RIGHT COLUMN | EDUCATION: B.Tech Computer Science, Mock Institute of Technology.",
        ]
        entities.append(_ent("AADHAAR", aadhaar_disp, masked_expected=aadhaar_mask))
        content = build_docx_bytes(
            body_paragraphs=body_paragraphs,
            core_author="TalentOps Synthetic",
            include_rsid=False,
        )
    else:
        sub_type = "cv_two_col_pdf"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        pdf = MinimalPdfBuilder(doc_id)
        left_ops = [
            PdfDrawOp(person.upper(), 40, 785, size=13, bold=True),
            PdfDrawOp("CONTACT & KYC", 40, 750, size=10, bold=True),
            PdfDrawOp(f"Location: {city} {pin}", 40, 730, size=9),
            PdfDrawOp(f"Tel: {mobile}", 40, 712, size=9),
            PdfDrawOp(f"Email: {email}", 40, 694, size=9),
            PdfDrawOp(f"PAN: {pan}", 40, 676, size=9),
            PdfDrawOp("SKILLS", 40, 640, size=10, bold=True),
            PdfDrawOp("Python, FastAPI, Postgres", 40, 622, size=9),
            PdfDrawOp("ONNX, React, Docker", 40, 606, size=9),
        ]
        right_ops = [
            PdfDrawOp("PROFESSIONAL EXPERIENCE", 270, 785, size=11, bold=True),
            PdfDrawOp("Lead Architect - Synthetic Systems Pvt Ltd (2023-2026)", 270, 760, size=10, bold=True),
            PdfDrawOp("Designed multi-tenant Postgres RLS services in ap-south-1.", 270, 742, size=9),
            PdfDrawOp("Senior Developer - Fixture Cloud LLP (2020-2023)", 270, 710, size=10, bold=True),
            PdfDrawOp("Built deterministic document parsers and validation suites.", 270, 692, size=9),
            PdfDrawOp("EDUCATION", 270, 650, size=11, bold=True),
            PdfDrawOp("M.Tech Information Security (2018-2020)", 270, 630, size=9),
        ]
        pdf.add_text_page(left_ops + right_ops)
        content = pdf.build()

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="multi_column_cv",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=False,
        expected_entities=entities,
        planted_lookalikes=[{"lookalike_type": "PINCODE", "value": pin}],
        expected_hidden_layers=[],
        sha256=hashlib.sha256(content).hexdigest(),
    )


def generate_hidden_leak_doc(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    pan_body = idf.pan("P")
    email_body = idf.email(f"legal{idx:03d}")
    pan_del = idf.pan("C")
    aadhaar_comment, aadhaar_mask = idf.aadhaar(formatted=True)
    mobile_hdr = idf.mobile("intl")
    api_key = idf.fake_api_key()
    jwt_tok = idf.fake_jwt()

    if idx % 2 == 0:
        sub_type = "docx_tracked_comments"
        rel = f"files/{doc_id}.docx"
        mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        email_ins = idf.email(f"closing{idx:03d}")
        content = build_docx_bytes(
            body_paragraphs=[
                f"CONFIDENTIAL AGREEMENT DRAFT #{idx:04d} (SYNTHETIC)",
                f"Primary Signatory PAN: {pan_body}  |  Counsel Email: {email_body}",
            ],
            insertions=[f"Accepted Clause: Notify {email_ins} prior to closing."],
            deletions=[f"Deleted Prior Counterparty PAN: {pan_del} and Secret Key {api_key}"],
            comments=[("ReviewerSynth", f"Check Aadhaar {aadhaar_comment} before redaction export.")],
            header_text=f"Header Emergency Contact: {mobile_hdr}",
            footer_text=f"Footer Token Ref: {jwt_tok}",
            core_author=f"LegalCounsel ({email_body})",
            custom_props={"ClientPAN": pan_del, "Classification": "Restricted-Synthetic"},
            include_rsid=True,
        )
        expected_entities = [
            _ent("PAN", pan_body, location="body"),
            _ent("EMAIL", email_body, location="body"),
            _ent("EMAIL", email_ins, location="revision"),
            _ent("PAN", pan_del, location="revision"),
            _ent("API_KEY", api_key, location="revision"),
            _ent("AADHAAR", aadhaar_comment, location="comment", masked_expected=aadhaar_mask),
            _ent("IN_MOBILE", mobile_hdr, location="header"),
            _ent("JWT", jwt_tok, location="footer"),
        ]
        hidden_layers = [
            "docx_w_ins", "docx_w_del", "docx_rsid", "docx_comments",
            "docx_core_props", "docx_custom_props", "docx_header_footer",
        ]
    else:
        sub_type = "pdf_js_hidden"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        pdf = MinimalPdfBuilder(doc_id)
        ops = [
            PdfDrawOp(f"BOARD MEMO #{idx:04d} (SYNTHETIC)", 50, 790, size=14, bold=True),
            PdfDrawOp(f"Authorized Officer PAN: {pan_body}", 50, 750, size=10),
            PdfDrawOp(f"Audit Contact: {email_body}", 50, 726, size=10),
            PdfDrawOp(f"API Key Ref: {api_key}", 50, 702, size=10),
        ]
        annots = [
            {
                "rect": [50, 660, 320, 685],
                "author": f"AnnotAuthor-{pan_del}",
                "contents": f"Hidden note: verify Aadhaar {aadhaar_comment} and mobile {mobile_hdr}",
            }
        ]
        pdf.add_text_page(ops, annots=annots)
        pdf.info = {
            "Title": f"Board Memo {idx:04d}",
            "Author": f"SynthExec {pan_del}",
            "Subject": f"Contact {email_body}",
            "Creator": "SyntheticWriter 1.0",
            "Producer": "CleanRoomPDF",
            "CreationDate": "D:20260101000000Z",
        }
        pdf.xmp_xml = (
            '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/">'
            f'<rdf:Description rdf:about=""><dc:creator><rdf:Seq><rdf:li>XMP-{pan_del}</rdf:li></rdf:Seq></dc:creator>'
            '<xmpMM:History><rdf:Seq><rdf:li>Edited prior draft</rdf:li></rdf:Seq></xmpMM:History>'
            '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
        )
        pdf.javascript = f'app.alert("Synthetic JS leak test: {pan_del}");'
        pdf.open_action_js = f'app.alert("OpenAction JS test {email_body}");'
        pdf.outlines = [f"Section 1 - {pan_body}", f"Hidden Bookmark - {pan_del}"]
        pdf.ocg_hidden_text = [f"Hidden OCG Layer Aadhaar: {aadhaar_comment}"]
        content = pdf.build()
        expected_entities = [
            _ent("PAN", pan_body, location="body"),
            _ent("EMAIL", email_body, location="body"),
            _ent("API_KEY", api_key, location="body"),
            _ent("AADHAAR", aadhaar_comment, location="ocg_layer", masked_expected=aadhaar_mask),
            _ent("PAN", pan_del, location="annotation"),
            _ent("IN_MOBILE", mobile_hdr, location="annotation"),
        ]
        hidden_layers = [
            "pdf_javascript", "pdf_open_action", "pdf_aa", "pdf_info_metadata",
            "pdf_xmp_metadata", "pdf_annotations", "pdf_outlines", "pdf_ocproperties",
        ]

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="hidden_leak_doc",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=False,
        expected_entities=expected_entities,
        planted_lookalikes=[],
        expected_hidden_layers=hidden_layers,
        sha256=hashlib.sha256(content).hexdigest(),
    )


def generate_tabular_risk(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    pan_vis = idf.pan("P")
    gstin_vis = idf.gstin()
    email_vis = idf.email(f"vendor{idx:03d}")
    mobile_vis = idf.mobile("plain")
    ifsc_vis = idf.ifsc()
    upi_vis = idf.upi(f"tab{idx:03d}")

    if idx % 2 == 0:
        sub_type = "xlsx_hidden_sheets"
        rel = f"files/{doc_id}.xlsx"
        mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

        aadhaar_hid, aadhaar_mask = idf.aadhaar(formatted=True)
        pan_vhid = idf.pan("C")
        api_vhid = idf.fake_api_key()

        wb = openpyxl.Workbook()
        fixed_dt = _dt.datetime(2026, 1, 1, 0, 0, 0)
        wb.properties.created = fixed_dt
        wb.properties.modified = fixed_dt
        wb.properties.creator = f"FinanceLead {email_vis}"
        wb.properties.title = "Synthetic Vendor Ledger"

        ws_vis = wb.active
        ws_vis.title = "Vendor_Ledger"
        ws_vis.append(["VendorName", "GSTIN", "PAN", "IFSC", "Email", "Mobile"])
        ws_vis.append([idf.company_name(), gstin_vis, pan_vis, ifsc_vis, email_vis, mobile_vis])
        ws_vis["C2"].comment = Comment(f"Verify hidden sheet Aadhaar {aadhaar_hid}", "AuditBot")

        ws_hid = wb.create_sheet("Hidden_KYC")
        ws_hid.sheet_state = "hidden"
        ws_hid.append(["Applicant", "Aadhaar", "UPI"])
        ws_hid.append([idf.person_name(), aadhaar_hid, upi_vis])

        ws_vhid = wb.create_sheet("VeryHidden_Secrets")
        ws_vhid.sheet_state = "veryHidden"
        ws_vhid.append(["KeyLabel", "PAN", "Token"])
        ws_vhid.append(["sandbox_cred", pan_vhid, api_vhid])

        wb.defined_names.add(DefinedName("HiddenTaxId", attr_text="VeryHidden_Secrets!$B$2"))

        raw_buf = io.BytesIO()
        wb.save(raw_buf)
        content = _normalize_xlsx_zip(raw_buf.getvalue())

        expected_entities = [
            _ent("GSTIN", gstin_vis, location="body"),
            _ent("PAN", pan_vis, location="body"),
            _ent("IFSC", ifsc_vis, location="body"),
            _ent("EMAIL", email_vis, location="body"),
            _ent("IN_MOBILE", mobile_vis, location="body"),
            _ent("AADHAAR", aadhaar_hid, location="hidden_sheet", masked_expected=aadhaar_mask),
            _ent("UPI_VPA", upi_vis, location="hidden_sheet"),
            _ent("PAN", pan_vhid, location="very_hidden_sheet"),
            _ent("API_KEY", api_vhid, location="very_hidden_sheet"),
        ]
        hidden_layers = [
            "xlsx_hidden_sheet", "xlsx_very_hidden_sheet", "xlsx_comments",
            "xlsx_defined_names", "xlsx_workbook_props",
        ]
    else:
        sub_type = "csv_formula_injection"
        rel = f"files/{doc_id}.csv"
        mime = "text/csv"
        aadhaar_csv, aadhaar_mask = idf.aadhaar(formatted=False)

        csv_buf = io.StringIO()
        writer = csv.writer(csv_buf, lineterminator="\n")
        writer.writerow(["RowID", "PayloadFormula", "PAN", "GSTIN", "Aadhaar", "Email", "Mobile", "UPI"])
        writer.writerow(["1", "=cmd|' /C calc'!A0", pan_vis, gstin_vis, aadhaar_csv, email_vis, mobile_vis, upi_vis])
        writer.writerow(["2", "+SUM(1+1)", "", "", "", "", "", ""])
        writer.writerow(["3", "-2+3+cmd|' /C notepad'!A0", "", "", "", "", "", ""])
        writer.writerow(["4", "@SUM(1+1)*cmd|' /C whoami'!A0", "", "", "", "", "", ""])
        writer.writerow(["5", "\t=HYPERLINK(\"http://example.invalid\",\"click\")", "", "", "", "", "", ""])
        writer.writerow(["6", "\r=1+1", "", "", "", "", "", ""])
        content = csv_buf.getvalue().encode("utf-8")

        expected_entities = [
            _ent("PAN", pan_vis, location="body"),
            _ent("GSTIN", gstin_vis, location="body"),
            _ent("AADHAAR", aadhaar_csv, location="body", masked_expected=aadhaar_mask),
            _ent("EMAIL", email_vis, location="body"),
            _ent("IN_MOBILE", mobile_vis, location="body"),
            _ent("UPI_VPA", upi_vis, location="body"),
        ]
        hidden_layers = ["csv_formula_injection"]

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="tabular_risk",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=False,
        expected_entities=expected_entities,
        planted_lookalikes=[],
        expected_hidden_layers=hidden_layers,
        sha256=hashlib.sha256(content).hexdigest(),
    )


def generate_negative_control(
    doc_id: str, idx: int, rng: random.Random, idf: SyntheticIdentityFactory, files_dir: Path
) -> GeneratedDocRecord:
    """Generate a 100% zero-PII document with realistic safe numeric look-alikes."""
    utr_invalid_1 = idf.fake_utr_lookalike()
    utr_invalid_2 = idf.fake_utr_lookalike()
    inv_no = f"INV-2026-{idx:04d}"
    hsn = str(rng.choice((998314, 998313, 847130, 851762, 490110)))
    pincode = rng.choice(("560001", "400001", "110001", "600001", "500001"))
    # Avoid 10-digit numbers starting 6-9 so we don't collide with mobile regex; use 5-8 digit serials & 12-digit Verhoeff-invalid UTRs
    po_no = f"PO-450{idx:03d}"
    total_amt = f"INR {rng.randint(12, 95)},{rng.randint(100, 999)}.00"

    clean_lines = [
        f"STANDARD OPERATING PROCEDURE & TAX SCHEDULE #{idx:04d}",
        "Document Status: Public Reference - Zero Personal Data",
        f"Reference Code: {inv_no}  |  Purchase Order: {po_no}",
        f"SAC/HSN Classification: {hsn}  |  Standard GST Slab: 18%",
        f"Warehouse Postal Zone: {pincode}  |  Batch Total: {total_amt}",
        f"Settlement UTR Batch A: {utr_invalid_1}",
        f"Settlement UTR Batch B: {utr_invalid_2}",
        "Section 1: All public tariff lines are computed from published rate tables.",
        "Section 2: Retention schedules follow statutory accounting periods without personal records.",
        "Section 3: Telemetry version 2.4.18 uses non-routable build identifiers.",
    ]

    lookalikes = [
        {"lookalike_type": "UTR_12DIGIT", "value": utr_invalid_1},
        {"lookalike_type": "UTR_12DIGIT", "value": utr_invalid_2},
        {"lookalike_type": "HSN_SAC", "value": hsn},
        {"lookalike_type": "PINCODE", "value": pincode},
        {"lookalike_type": "INVOICE_NO", "value": inv_no},
    ]

    kind = idx % 6
    if kind == 0:
        sub_type = "neg_pdf"
        rel = f"files/{doc_id}.pdf"
        mime = "application/pdf"
        pdf = MinimalPdfBuilder(doc_id)
        ops = [PdfDrawOp("PUBLIC GST SCHEDULE & SOP", 50, 790, size=14, bold=True)]
        y = 750
        for line in clean_lines:
            ops.append(PdfDrawOp(line, 50, y, size=10))
            y -= 24
        pdf.add_text_page(ops)
        content = pdf.build()
    elif kind == 1:
        sub_type = "neg_docx"
        rel = f"files/{doc_id}.docx"
        mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        content = build_docx_bytes(
            body_paragraphs=clean_lines,
            core_author="StandardsCommittee",
            include_rsid=False,
        )
    elif kind == 2:
        sub_type = "neg_xlsx"
        rel = f"files/{doc_id}.xlsx"
        mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        wb = openpyxl.Workbook()
        fixed_dt = _dt.datetime(2026, 1, 1, 0, 0, 0)
        wb.properties.created = fixed_dt
        wb.properties.modified = fixed_dt
        wb.properties.creator = "StandardsCommittee"
        ws = wb.active
        ws.title = "Tariff_Schedule"
        ws.append(["RefCode", "HSN_SAC", "UTR_Ref", "ZonePin", "Amount"])
        ws.append([inv_no, hsn, utr_invalid_1, pincode, total_amt])
        ws.append([po_no, hsn, utr_invalid_2, pincode, "INR 18,400.00"])
        raw_buf = io.BytesIO()
        wb.save(raw_buf)
        content = _normalize_xlsx_zip(raw_buf.getvalue())
    elif kind == 3:
        sub_type = "neg_csv"
        rel = f"files/{doc_id}.csv"
        mime = "text/csv"
        csv_buf = io.StringIO()
        writer = csv.writer(csv_buf, lineterminator="\n")
        writer.writerow(["RefCode", "HSN_SAC", "UTR_Ref", "ZonePin", "Amount"])
        writer.writerow([inv_no, hsn, utr_invalid_1, pincode, total_amt])
        writer.writerow([po_no, hsn, utr_invalid_2, pincode, "INR 18400.00"])
        content = csv_buf.getvalue().encode("utf-8")
    elif kind == 4:
        sub_type = "neg_txt"
        rel = f"files/{doc_id}.txt"
        mime = "text/plain"
        content = ("\n".join(clean_lines) + "\n").encode("utf-8")
    else:
        sub_type = "neg_jpg"
        rel = f"files/{doc_id}.jpg"
        mime = "image/jpeg"
        content, _, _ = render_simulated_scan_jpeg(
            clean_lines, rng, title="PUBLIC TAX SCHEDULE (SCAN)", quality=65, blur_radius=0.3
        )

    out_path = files_dir / Path(rel).name
    out_path.write_bytes(content)

    return GeneratedDocRecord(
        doc_id=doc_id,
        archetype="negative_control",
        sub_type=sub_type,
        relative_path=rel,
        mime_type=mime,
        is_negative_control=True,
        expected_entities=[],
        planted_lookalikes=lookalikes,
        expected_hidden_layers=[],
        sha256=hashlib.sha256(content).hexdigest(),
    )


POSITIVE_ARCHETYPES = (
    ("gst_invoice", generate_gst_invoice),
    ("kyc_packet", generate_kyc_packet),
    ("multi_column_cv", generate_multi_column_cv),
    ("hidden_leak_doc", generate_hidden_leak_doc),
    ("tabular_risk", generate_tabular_risk),
)


def build_archetype_plan(count: int, neg_ratio: float = 0.25) -> list[str]:
    """Build deterministic list of archetype names totaling `count` with exact `neg_ratio`."""
    if count < 6:
        raise ValueError("count must be >= 6 so all 6 archetypes are represented")
    neg_count = round(count * neg_ratio)
    pos_count = count - neg_count
    plan: list[str] = []
    for i in range(pos_count):
        arch_name, _ = POSITIVE_ARCHETYPES[i % len(POSITIVE_ARCHETYPES)]
        plan.append(arch_name)
    plan.extend(["negative_control"] * neg_count)
    return plan


def generate_corpus(
    *,
    output_dir: Path,
    count: int = 100,
    seed: int = 20261218,
    neg_ratio: float = 0.25,
) -> dict[str, Any]:
    """Generate a deterministic synthetic corpus and return its manifest dict."""
    rng = random.Random(seed)
    idf = SyntheticIdentityFactory(rng)

    files_dir = output_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)

    # Remove stale generated files in files_dir if re-generating a smaller count
    for existing in files_dir.iterdir():
        if existing.is_file():
            existing.unlink()

    plan = build_archetype_plan(count, neg_ratio=neg_ratio)
    gen_map = dict(POSITIVE_ARCHETYPES)

    records: list[GeneratedDocRecord] = []
    archetype_counts: dict[str, int] = {name: 0 for name, _ in POSITIVE_ARCHETYPES}
    archetype_counts["negative_control"] = 0

    for idx, arch in enumerate(plan, start=1):
        doc_id = f"doc_{idx:04d}"
        if arch == "negative_control":
            rec = generate_negative_control(doc_id, idx, rng, idf, files_dir)
        else:
            rec = gen_map[arch](doc_id, idx, rng, idf, files_dir)
        records.append(rec)
        archetype_counts[arch] += 1

    manifest: dict[str, Any] = {
        "schema_version": "1.0.0",
        "corpus_name": output_dir.name,
        "seed": seed,
        "total_docs": len(records),
        "negative_control_ratio": round(archetype_counts["negative_control"] / len(records), 4),
        "archetype_counts": archetype_counts,
        "documents": [
            {
                "doc_id": r.doc_id,
                "archetype": r.archetype,
                "sub_type": r.sub_type,
                "relative_path": r.relative_path,
                "mime_type": r.mime_type,
                "is_negative_control": r.is_negative_control,
                "expected_entities": r.expected_entities,
                "planted_lookalikes": r.planted_lookalikes,
                "expected_hidden_layers": r.expected_hidden_layers,
                "sha256": r.sha256,
            }
            for r in records
        ],
    }

    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ClearGate deterministic synthetic golden corpus.")
    parser.add_argument("--count", type=int, default=100, help="Number of synthetic documents (e.g., 100 or 300).")
    parser.add_argument("--seed", type=int, default=20261218, help="Deterministic PRNG seed.")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("fixtures/synthetic/spike_100"),
        help="Output directory for generated files and manifest.json.",
    )
    parser.add_argument("--neg-ratio", type=float, default=0.25, help="Fraction of zero-PII negative control docs.")
    args = parser.parse_args()

    manifest = generate_corpus(
        output_dir=args.out,
        count=args.count,
        seed=args.seed,
        neg_ratio=args.neg_ratio,
    )
    print(
        json.dumps(
            {
                "status": "ok",
                "output_dir": str(args.out),
                "total_docs": manifest["total_docs"],
                "negative_control_ratio": manifest["negative_control_ratio"],
                "archetype_counts": manifest["archetype_counts"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

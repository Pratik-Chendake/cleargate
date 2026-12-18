"""Forensic PDF sanitization via selective 300-DPI raster burn-in and fresh tree rebuild.

Security invariants:
- Never imports AGPL PDF libraries; uses ``pypdfium2`` + ``Pillow`` + ``pikepdf``.
- Never draws vector/annotation overlays over live PDF text; touched pages are
  rendered to 300-DPI bitmaps with ``+2pt`` padding, burned with solid blackout
  rectangles (or UIDAI ``XXXX XXXX 1234`` labels), and re-embedded as flat raster
  page XObjects.
- Rebuilds the entire PDF inside a fresh ``pikepdf.Pdf.new()`` container so
  incremental ``%%EOF`` revision history and orphan objects cannot survive, and
  strips ``/Info``, XMP ``/Metadata`` (``xmpMM:History``), ``/Annots``,
  ``/Outlines``, ``/AcroForm``, ``/EmbeddedFiles``, ``/OCProperties``,
  ``/JavaScript``, ``/AA``, and ``/OpenAction``.
- Never logs raw PII values or document text.
"""

from __future__ import annotations

import hashlib
import io
import logging
import math
import os
import struct
import tempfile
import zlib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pikepdf
import pypdfium2 as pdfium  # type: ignore[import-untyped]
from PIL import Image, ImageChops, ImageDraw, ImageFont

from .models import (
    CompressionMode,
    ForensicRedactionError,
    ForensicVerificationError,
    PdfCompressionConfig,
    PdfSanitizeOptions,
    RedactionDecision,
    RedactionOutput,
    VerificationReport,
    coerce_decision,
    normalize_uidai_mask,
)

logger = logging.getLogger("doc_worker.redaction.pdf_forensic")

FORBIDDEN_ROOT_KEYS: tuple[str, ...] = (
    "/Metadata",
    "/Outlines",
    "/AcroForm",
    "/EmbeddedFiles",
    "/OCProperties",
    "/JavaScript",
    "/JS",
    "/AA",
    "/OpenAction",
    "/StructTreeRoot",
    "/MarkInfo",
    "/PieceInfo",
    "/Collection",
    "/SpiderInfo",
    "/Threads",
    "/URI",
    "/Legal",
    "/Requirements",
    "/Perms",
    "/DSS",
    "/AF",
    "/PageLabels",
)

FORBIDDEN_NAMES_KEYS: tuple[str, ...] = (
    "/EmbeddedFiles",
    "/JavaScript",
    "/JS",
    "/AP",
    "/URLS",
)

FORBIDDEN_PAGE_KEYS: tuple[str, ...] = (
    "/Annots",
    "/AA",
    "/Metadata",
    "/PieceInfo",
    "/StructParents",
    "/B",
    "/Tabs",
    "/PresSteps",
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PostVerifierHook = Callable[[Path, Sequence[RedactionDecision]], VerificationReport]


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.lstrip("#")
    return (
        int(cleaned[0:2], 16),
        int(cleaned[2:4], 16),
        int(cleaned[4:6], 16),
    )


def _load_font(size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # pragma: no cover - Pillow < 10.1 fallback
        return ImageFont.load_default()


def _is_grayscale(img: Image.Image) -> bool:
    if img.mode == "L":
        return True
    if img.mode != "RGB":
        img = img.convert("RGB")
    r, g, b = img.split()
    return (
        ImageChops.difference(r, g).getextrema() == (0, 0)
        and ImageChops.difference(r, b).getextrema() == (0, 0)
    )


def _is_bilevel(gray_img: Image.Image) -> bool:
    colors = gray_img.getcolors(maxcolors=3)
    if colors is None:
        return False
    return all(val in (0, 255) for _, val in colors)


def _extract_png_zlib_payload(png_bytes: bytes) -> bytes:
    """Extract concatenated IDAT zlib bytes from a Pillow-encoded PNG."""
    if not png_bytes.startswith(_PNG_SIGNATURE):
        raise ForensicRedactionError("Invalid internal PNG stream signature")
    pos = len(_PNG_SIGNATURE)
    idat_parts: list[bytes] = []
    total_len = len(png_bytes)
    while pos + 8 <= total_len:
        chunk_len, chunk_type = struct.unpack(">I4s", png_bytes[pos : pos + 8])
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > total_len:
            break
        if chunk_type == b"IDAT":
            idat_parts.append(png_bytes[data_start:data_end])
        elif chunk_type == b"IEND":
            break
        pos = data_end + 4
    if not idat_parts:
        raise ForensicRedactionError("Missing IDAT chunk in encoded PNG stream")
    return b"".join(idat_parts)


def _resolve_compression_mode(
    img: Image.Image,
    cfg: PdfCompressionConfig,
) -> tuple[CompressionMode, Image.Image]:
    """Select optimal PDF image stream encoding and color mode."""
    working = img.convert("L") if _is_grayscale(img) else img.convert("RGB")

    if cfg.compression != "auto":
        return cfg.compression, working

    if working.mode == "L" and cfg.bilevel_auto_detect and _is_bilevel(working):
        return "png", working

    # Sample up to threshold unique colors on a quick downscaled proxy first,
    # then verify exact color count when borderline.
    probe = working.resize((min(512, working.width), min(512, working.height)))
    unique = probe.getcolors(maxcolors=cfg.grayscale_threshold_unique_colors)
    if unique is not None:
        return "png", working
    return "jpeg", working


def _build_image_xobject(
    pdf: pikepdf.Pdf,
    img: Image.Image,
    cfg: PdfCompressionConfig,
) -> pikepdf.Stream:
    """Encode a Pillow image into a PDF Image XObject with tuned compression."""
    mode, prepared = _resolve_compression_mode(img, cfg)
    width, height = prepared.size

    if mode == "jpeg":
        buf = io.BytesIO()
        prepared.save(buf, format="JPEG", quality=cfg.jpeg_quality, optimize=True)
        color_space = pikepdf.Name.DeviceGray if prepared.mode == "L" else pikepdf.Name.DeviceRGB
        return pikepdf.Stream(
            pdf,
            buf.getvalue(),
            Type=pikepdf.Name.XObject,
            Subtype=pikepdf.Name.Image,
            Width=width,
            Height=height,
            ColorSpace=color_space,
            BitsPerComponent=8,
            Filter=pikepdf.Name.DCTDecode,
        )

    if mode == "ccitt":
        bilevel = prepared.convert("1")
        # 1-bit packed pixels (MSB first) with FlateDecode ensures universal viewer support.
        compressed = zlib.compress(bilevel.tobytes(), level=cfg.flate_compress_level)
        return pikepdf.Stream(
            pdf,
            compressed,
            Type=pikepdf.Name.XObject,
            Subtype=pikepdf.Name.Image,
            Width=width,
            Height=height,
            ColorSpace=pikepdf.Name.DeviceGray,
            BitsPerComponent=1,
            Filter=pikepdf.Name.FlateDecode,
        )

    if mode == "png":
        buf = io.BytesIO()
        prepared.save(buf, format="PNG", compress_level=cfg.png_compress_level, optimize=True)
        zlib_payload = _extract_png_zlib_payload(buf.getvalue())
        colors = 1 if prepared.mode == "L" else 3
        color_space = pikepdf.Name.DeviceGray if prepared.mode == "L" else pikepdf.Name.DeviceRGB
        return pikepdf.Stream(
            pdf,
            zlib_payload,
            Type=pikepdf.Name.XObject,
            Subtype=pikepdf.Name.Image,
            Width=width,
            Height=height,
            ColorSpace=color_space,
            BitsPerComponent=8,
            Filter=pikepdf.Name.FlateDecode,
            DecodeParms=pikepdf.Dictionary(
                Predictor=15,
                Colors=colors,
                BitsPerComponent=8,
                Columns=width,
            ),
        )

    # Default "flate": raw uncompressed scanlines compressed with zlib FlateDecode.
    compressed = zlib.compress(prepared.tobytes(), level=cfg.flate_compress_level)
    color_space = pikepdf.Name.DeviceGray if prepared.mode == "L" else pikepdf.Name.DeviceRGB
    return pikepdf.Stream(
        pdf,
        compressed,
        Type=pikepdf.Name.XObject,
        Subtype=pikepdf.Name.Image,
        Width=width,
        Height=height,
        ColorSpace=color_space,
        BitsPerComponent=8,
        Filter=pikepdf.Name.FlateDecode,
    )


def _resolve_burn_label(decision: RedactionDecision, options: PdfSanitizeOptions) -> str | None:
    """Return the replacement label to burn onto the blackout box, or None for solid black."""
    entity_upper = decision.entity_type.upper()

    if entity_upper == "AADHAAR":
        if decision.action == "MASK_LAST4" and options.aadhaar_mode == "mask_last4":
            return normalize_uidai_mask(decision.masked_replacement or decision.label_text)
        if not options.burn_labels:
            return None
        return decision.label_text or "[AADHAAR REDACTED]"

    if decision.action == "MASK_LAST4":
        return decision.masked_replacement or decision.label_text or f"[{entity_upper} MASKED]"

    if decision.action == "PSEUDONYMIZE":
        return decision.masked_replacement or decision.label_text or f"[{entity_upper}]"

    # REDACT
    if not options.burn_labels:
        return None
    return decision.label_text or f"[{entity_upper} REDACTED]"


def _draw_centered_label(
    draw: ImageDraw.ImageDraw,
    box: tuple[int, int, int, int],
    label: str,
    text_rgb: tuple[int, int, int],
) -> None:
    """Draw label inside box, shrinking font so it never overflows the blackout box."""
    px0, py0, px1, py1 = box
    box_w = px1 - px0
    box_h = py1 - py0
    if box_w < 14 or box_h < 10 or not label:
        return

    max_w = box_w - 4
    max_h = box_h - 2
    start_size = max(8, min(36, int(box_h * 0.65)))

    chosen_font: ImageFont.ImageFont | ImageFont.FreeTypeFont | None = None
    chosen_text = label
    chosen_bbox: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)

    for size in range(start_size, 6, -2):
        font = _load_font(size)
        tb = draw.textbbox((0, 0), label, font=font)
        tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        if tw <= max_w and th <= max_h:
            chosen_font = font
            chosen_text = label
            chosen_bbox = tb
            break

    if chosen_font is None:
        # Try minimum readable size with truncation; skip if still wider than box.
        font = _load_font(7)
        for end in range(len(label), 2, -1):
            candidate = label[:end]
            tb = draw.textbbox((0, 0), candidate, font=font)
            if (tb[2] - tb[0]) <= max_w and (tb[3] - tb[1]) <= max_h:
                chosen_font = font
                chosen_text = candidate
                chosen_bbox = tb
                break

    if chosen_font is None:
        return

    tw = chosen_bbox[2] - chosen_bbox[0]
    th = chosen_bbox[3] - chosen_bbox[1]
    tx = px0 + (box_w - tw) / 2.0 - chosen_bbox[0]
    ty = py0 + (box_h - th) / 2.0 - chosen_bbox[1]
    draw.text((tx, ty), chosen_text, fill=text_rgb, font=chosen_font)


_FORBIDDEN_ACTION_SUBTYPES: frozenset[str] = frozenset(
    {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData"}
)


def _strip_nested_object_metadata(
    obj: pikepdf.Object,
    visited: set[tuple[int, int]],
) -> None:
    """Recursively remove metadata, private app blobs, OCGs, and actions from resources."""
    if isinstance(obj, pikepdf.Object):
        objgen = obj.objgen
        if objgen != (0, 0):
            if objgen in visited:
                return
            visited.add(objgen)

    if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
        for key in ("/Metadata", "/PieceInfo", "/OC", "/AA", "/A", "/JS", "/JavaScript", "/EF"):
            if key in obj:
                del obj[key]
        for key in list(obj.keys()):
            val = obj[key]
            if isinstance(val, (pikepdf.Dictionary, pikepdf.Stream, pikepdf.Array)):
                _strip_nested_object_metadata(val, visited)
    elif isinstance(obj, pikepdf.Array):
        for item in obj:
            if isinstance(item, (pikepdf.Dictionary, pikepdf.Stream, pikepdf.Array)):
                _strip_nested_object_metadata(item, visited)


def _sanitize_untouched_page(page_obj: pikepdf.Dictionary, options: PdfSanitizeOptions) -> None:
    """Strip annotations, scripts, page metadata, and OCG references from untouched pages."""
    if options.strip_hidden_structures or options.strip_metadata:
        for key in FORBIDDEN_PAGE_KEYS:
            if key in page_obj:
                del page_obj[key]

    if options.strip_hidden_structures and "/Resources" in page_obj:
        resources = page_obj["/Resources"]
        if isinstance(resources, pikepdf.Dictionary):
            if "/Properties" in resources:
                del resources["/Properties"]
            _strip_nested_object_metadata(resources, visited=set())


def _strip_catalog_and_trailer(out_pdf: pikepdf.Pdf, options: PdfSanitizeOptions) -> None:
    """Eliminate document /Info, XMP /Metadata, scripts, forms, outlines, and OCGs."""
    root = out_pdf.Root

    if options.strip_metadata:
        if "/Metadata" in root:
            del root["/Metadata"]
        for key in list(out_pdf.docinfo.keys()):
            del out_pdf.docinfo[key]
        if "/Info" in out_pdf.trailer:
            del out_pdf.trailer["/Info"]

    if options.strip_hidden_structures:
        for key in FORBIDDEN_ROOT_KEYS:
            if key == "/Metadata" and not options.strip_metadata:
                continue
            if key in root:
                del root[key]

        if "/Names" in root and isinstance(root["/Names"], pikepdf.Dictionary):
            names_dict = root["/Names"]
            for key in FORBIDDEN_NAMES_KEYS:
                if key in names_dict:
                    del names_dict[key]
            if len(names_dict) == 0:
                del root["/Names"]


class PdfForensicSanitizer:
    """Performs forensic PDF sanitization using selective raster burn-in and tree rebuild."""

    def sanitize(
        self,
        input_path: str | Path,
        output_path: str | Path,
        decisions: Sequence[RedactionDecision | Mapping[str, Any] | Any],
        options: PdfSanitizeOptions | None = None,
        post_verifier: PostVerifierHook | None = None,
    ) -> RedactionOutput:
        """Sanitize ``input_path`` and write the forensically rebuilt PDF to ``output_path``."""
        opts = options or PdfSanitizeOptions()
        src_path = Path(input_path)
        dst_path = Path(output_path)

        if not src_path.is_file():
            raise ForensicRedactionError(f"Input PDF does not exist: {src_path}")

        coerced = [coerce_decision(d) for d in decisions]
        active_decisions = [d for d in coerced if d.action != "IGNORE"]

        by_page: dict[int, list[RedactionDecision]] = {}
        entity_counter: Counter[str] = Counter()
        for decision in active_decisions:
            by_page.setdefault(decision.page_number, []).append(decision)
            entity_counter[decision.entity_type] += 1

        dst_path.parent.mkdir(parents=True, exist_ok=True)

        pdfium_doc = None
        src_pdf = None
        out_pdf = None

        try:
            pdfium_doc = pdfium.PdfDocument(str(src_path))
            page_count = len(pdfium_doc)
            if page_count < 1:
                raise ForensicRedactionError("Input PDF contains zero pages")

            for decision in coerced:
                if decision.page_number > page_count:
                    raise ForensicRedactionError(
                        f"Decision page_number {decision.page_number} exceeds page_count {page_count}"
                    )

            if opts.paranoid_rasterize_all_pages:
                touched_pages = list(range(1, page_count + 1))
            else:
                touched_pages = sorted(by_page.keys())
            touched_set = set(touched_pages)

            src_pdf = pikepdf.open(str(src_path))
            out_pdf = pikepdf.Pdf.new()

            blackout_rgb = _hex_to_rgb(opts.blackout_hex)
            text_rgb = _hex_to_rgb(opts.text_hex)
            scale = opts.compression.dpi / 72.0
            pad_px = math.ceil(opts.compression.padding_pt * scale)

            for page_num in range(1, page_count + 1):
                if page_num in touched_set:
                    self._append_rasterized_page(
                        pdfium_doc=pdfium_doc,
                        out_pdf=out_pdf,
                        page_num=page_num,
                        page_decisions=by_page.get(page_num, ()),
                        scale=scale,
                        pad_px=pad_px,
                        blackout_rgb=blackout_rgb,
                        text_rgb=text_rgb,
                        options=opts,
                    )
                else:
                    out_pdf.pages.append(src_pdf.pages[page_num - 1])
                    _sanitize_untouched_page(out_pdf.pages[-1].obj, opts)

            _strip_catalog_and_trailer(out_pdf, opts)
            out_pdf.remove_unreferenced_resources()

            self._write_atomic(out_pdf, dst_path)
        except ForensicRedactionError:
            raise
        except Exception as exc:
            raise ForensicRedactionError(f"PDF sanitization failed: {exc}") from exc
        finally:
            if out_pdf is not None:
                out_pdf.close()
            if src_pdf is not None:
                src_pdf.close()
            if pdfium_doc is not None:
                pdfium_doc.close()

        output_sha256 = self._sha256_file(dst_path)

        if post_verifier is not None:
            raw_report = post_verifier(dst_path, active_decisions)
            report = (
                raw_report
                if isinstance(raw_report, VerificationReport)
                else VerificationReport.model_validate(raw_report.model_dump())
            )
            if not report.passed:
                dst_path.unlink(missing_ok=True)
                raise ForensicVerificationError(
                    "Post-export verification failed: " + "; ".join(report.errors)
                )
        else:
            report = self.verify_structural_and_native_text(
                dst_path,
                touched_pages=touched_pages,
                options=opts,
            )
            if not report.passed:
                dst_path.unlink(missing_ok=True)
                raise ForensicVerificationError(
                    "Structural post-export verification failed: " + "; ".join(report.errors)
                )

        logger.info(
            "pdf_sanitized pages_total=%d pages_rasterized=%d active_decisions=%d sha256=%s",
            page_count,
            len(touched_pages),
            len(active_decisions),
            output_sha256,
        )

        return RedactionOutput(
            output_path=str(dst_path),
            output_sha256=output_sha256,
            pages_rasterized=touched_pages,
            entity_counts=dict(sorted(entity_counter.items())),
            verification=report,
        )

    def _append_rasterized_page(
        self,
        *,
        pdfium_doc: pdfium.PdfDocument,
        out_pdf: pikepdf.Pdf,
        page_num: int,
        page_decisions: Sequence[RedactionDecision],
        scale: float,
        pad_px: int,
        blackout_rgb: tuple[int, int, int],
        text_rgb: tuple[int, int, int],
        options: PdfSanitizeOptions,
    ) -> None:
        pdfium_page = pdfium_doc[page_num - 1]
        bitmap = None
        try:
            page_w_pt, page_h_pt = pdfium_page.get_size()
            bitmap = pdfium_page.render(scale=scale)
            pil_img = bitmap.to_pil().convert("RGB")
        finally:
            if bitmap is not None:
                bitmap.close()
            pdfium_page.close()

        img_w, img_h = pil_img.size
        draw = ImageDraw.Draw(pil_img)

        for decision in page_decisions:
            bbox = decision.bbox
            px0 = max(0, math.floor(bbox.x0 * img_w) - pad_px)
            py0 = max(0, math.floor(bbox.y0 * img_h) - pad_px)
            px1 = min(img_w, math.ceil(bbox.x1 * img_w) + pad_px)
            py1 = min(img_h, math.ceil(bbox.y1 * img_h) + pad_px)
            if px1 <= px0 or py1 <= py0:
                continue

            draw.rectangle((px0, py0, px1, py1), fill=blackout_rgb)
            label = _resolve_burn_label(decision, options)
            if label:
                _draw_centered_label(draw, (px0, py0, px1, py1), label, text_rgb)

        img_xobj = _build_image_xobject(out_pdf, pil_img, options.compression)
        content_bytes = f"q {page_w_pt:.4f} 0 0 {page_h_pt:.4f} 0 0 cm /Im0 Do Q\n".encode("ascii")

        new_page = out_pdf.add_blank_page(page_size=(page_w_pt, page_h_pt))
        new_page.obj["/Resources"] = pikepdf.Dictionary(
            XObject=pikepdf.Dictionary(Im0=img_xobj),
        )
        new_page.obj["/Contents"] = pikepdf.Stream(out_pdf, content_bytes)

    def _write_atomic(self, out_pdf: pikepdf.Pdf, dst_path: Path) -> None:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".sanitized-",
            suffix=".pdf",
            dir=str(dst_path.parent),
        )
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            out_pdf.save(
                str(tmp_path),
                linearize=False,
                object_stream_mode=pikepdf.ObjectStreamMode.generate,
                compress_streams=True,
            )
            os.replace(tmp_path, dst_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def verify_structural_and_native_text(
        self,
        pdf_path: str | Path,
        *,
        touched_pages: Sequence[int],
        options: PdfSanitizeOptions | None = None,
    ) -> VerificationReport:
        """Fail-closed self-check verifying clean structure and zero native text on raster pages."""
        opts = options or PdfSanitizeOptions()
        path = Path(pdf_path)
        raw_bytes = path.read_bytes()
        errors: list[str] = []

        eof_count = raw_bytes.count(b"%%EOF")
        if eof_count != 1:
            errors.append(f"Expected single %%EOF marker after rebuild, found {eof_count}")

        startxref_count = raw_bytes.count(b"startxref")
        if startxref_count != 1:
            errors.append(f"Expected single startxref marker after rebuild, found {startxref_count}")

        metadata_stripped = True
        hidden_layers_stripped = True
        residual_matches = 0

        with pikepdf.open(str(path)) as check_pdf:
            if opts.strip_metadata:
                if "/Info" in check_pdf.trailer or len(check_pdf.docinfo) > 0:
                    metadata_stripped = False
                    errors.append("Residual /Info dictionary detected in PDF trailer")
                if "/Metadata" in check_pdf.Root:
                    metadata_stripped = False
                    errors.append("Residual /Metadata XMP stream detected in PDF catalog")

            if opts.strip_hidden_structures:
                for key in FORBIDDEN_ROOT_KEYS:
                    if key == "/Metadata":
                        continue
                    if key in check_pdf.Root:
                        hidden_layers_stripped = False
                        errors.append(f"Residual catalog key detected: {key}")

                if "/Names" in check_pdf.Root and isinstance(
                    check_pdf.Root["/Names"], pikepdf.Dictionary
                ):
                    names_dict = check_pdf.Root["/Names"]
                    for key in FORBIDDEN_NAMES_KEYS:
                        if key in names_dict:
                            hidden_layers_stripped = False
                            errors.append(f"Residual /Names key detected: {key}")

                for idx, page in enumerate(check_pdf.pages, start=1):
                    for key in FORBIDDEN_PAGE_KEYS:
                        if key in page.obj:
                            hidden_layers_stripped = False
                            errors.append(f"Residual page {idx} key detected: {key}")

            if opts.strip_metadata or opts.strip_hidden_structures:
                for obj in check_pdf.objects:
                    if not isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                        continue
                    obj_dict = obj if isinstance(obj, pikepdf.Dictionary) else obj.stream_dict
                    obj_type = str(obj_dict.get("/Type", ""))
                    obj_subtype = str(obj_dict.get("/Subtype", ""))
                    action_subtype = str(obj_dict.get("/S", ""))
                    if opts.strip_metadata and (obj_type == "/Metadata" or obj_subtype == "/XML"):
                        metadata_stripped = False
                        errors.append("Residual indirect metadata/XML stream object detected")
                    if opts.strip_hidden_structures and (
                        obj_type in ("/EmbeddedFile", "/Filespec")
                        or obj_subtype == "/EmbeddedFile"
                        or "/JS" in obj_dict
                        or "/JavaScript" in obj_dict
                        or action_subtype in _FORBIDDEN_ACTION_SUBTYPES
                    ):
                        hidden_layers_stripped = False
                        errors.append("Residual embedded file or active script/action detected")

        if touched_pages:
            doc = pdfium.PdfDocument(str(path))
            try:
                for page_num in touched_pages:
                    page = doc[page_num - 1]
                    textpage = page.get_textpage()
                    try:
                        extracted = textpage.get_text_bounded().strip()
                    finally:
                        textpage.close()
                        page.close()
                    if extracted:
                        residual_matches += 1
                        errors.append(
                            f"Rasterized page {page_num} still contains native extractable text"
                        )
            finally:
                doc.close()

        passed = (
            len(errors) == 0
            and metadata_stripped
            and hidden_layers_stripped
            and residual_matches == 0
        )
        return VerificationReport(
            passed=passed,
            residual_matches=residual_matches,
            metadata_stripped=metadata_stripped,
            hidden_layers_stripped=hidden_layers_stripped,
            ocr_recheck_passed=False,
            errors=errors,
        )


def sanitize_pdf(
    input_path: str | Path,
    output_path: str | Path,
    decisions: Sequence[RedactionDecision | Mapping[str, Any] | Any],
    options: PdfSanitizeOptions | None = None,
    post_verifier: PostVerifierHook | None = None,
) -> RedactionOutput:
    """Convenience wrapper around :class:`PdfForensicSanitizer`."""
    return PdfForensicSanitizer().sanitize(
        input_path=input_path,
        output_path=output_path,
        decisions=decisions,
        options=options,
        post_verifier=post_verifier,
    )

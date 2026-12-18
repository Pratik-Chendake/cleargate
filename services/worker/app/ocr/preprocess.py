"""Image safety guard, >2K downscaling, contrast/deskew preprocessing, and affine mapping.

Never logs raw image contents or extracted PII. Never imports PyMuPDF (fitz).
"""

from __future__ import annotations

import io
import logging
import math
import warnings
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter, ImageOps

from app.ocr.models import (
    AffineTransform2D,
    BBoxNormalized,
    ImageSafetyConfig,
    PreprocessConfig,
)

logger = logging.getLogger(__name__)


class ImageSafetyError(ValueError):
    """Raised when an input image violates decompression-bomb, size, or format guards."""


@dataclass
class PreprocessedPage:
    """Result of preprocessing a single page image."""

    image: Image.Image
    transform: AffineTransform2D


def _normalize_image_mode(img: Image.Image) -> Image.Image:
    """Convert exotic PIL modes (RGBA, CMYK, P, 1, LA, I;16) safely to RGB."""
    if img.mode == "RGB":
        return img
    if img.mode in ("RGBA", "LA", "PA"):
        rgba = img.convert("RGBA")
        background = Image.new("RGB", rgba.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.split()[3])
        return background
    if img.mode.startswith("I"):
        arr = np.asarray(img, dtype=np.float64)
        if arr.size > 0:
            max_val = float(arr.max())
            min_val = float(arr.min())
            if max_val > min_val:
                arr = ((arr - min_val) / (max_val - min_val)) * 255.0
            else:
                arr = np.zeros_like(arr)
        gray = Image.fromarray(arr.clip(0, 255).astype(np.uint8), mode="L")
        return gray.convert("RGB")
    return img.convert("RGB")


def load_safe_image(
    source: bytes | bytearray | Path | str | Image.Image,
    safety: ImageSafetyConfig | None = None,
) -> Image.Image:
    """Decode an untrusted image enforcing MAX_IMAGE_PIXELS, byte size, and format caps."""
    cfg = safety or ImageSafetyConfig()

    if isinstance(source, Image.Image):
        w, h = source.size
        if w <= 0 or h <= 0:
            raise ImageSafetyError("Image has non-positive dimensions.")
        if w * h > cfg.max_image_pixels:
            raise ImageSafetyError(
                f"Image pixel count {w * h} exceeds safety cap {cfg.max_image_pixels}."
            )
        transposed = ImageOps.exif_transpose(source)
        return _normalize_image_mode(transposed)

    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise ImageSafetyError(f"Image path does not exist: {path.name}")
        size_bytes = path.stat().st_size
        if size_bytes > cfg.max_file_bytes:
            raise ImageSafetyError(
                f"Image file size {size_bytes} exceeds cap {cfg.max_file_bytes} bytes."
            )
        raw_bytes = path.read_bytes()
    else:
        raw_bytes = bytes(source)
        if len(raw_bytes) > cfg.max_file_bytes:
            raise ImageSafetyError(
                f"Image byte length {len(raw_bytes)} exceeds cap {cfg.max_file_bytes} bytes."
            )

    if not raw_bytes:
        raise ImageSafetyError("Empty image payload.")

    previous_limit = Image.MAX_IMAGE_PIXELS
    try:
        Image.MAX_IMAGE_PIXELS = cfg.max_image_pixels
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw_bytes)) as opened:
                fmt = (opened.format or "").upper()
                if fmt and fmt not in cfg.allowed_formats:
                    raise ImageSafetyError(f"Unsupported image format: {fmt}")
                w, h = opened.size
                if w <= 0 or h <= 0:
                    raise ImageSafetyError("Image has non-positive dimensions.")
                if w * h > cfg.max_image_pixels:
                    raise ImageSafetyError(
                        f"Image pixel count {w * h} exceeds safety cap {cfg.max_image_pixels}."
                    )
                opened.load()
                transposed = ImageOps.exif_transpose(opened)
                return _normalize_image_mode(transposed)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ImageSafetyError("Image rejected by decompression bomb guard.") from exc
    except ImageSafetyError:
        raise
    except Exception as exc:
        raise ImageSafetyError(f"Failed to decode image safely: {type(exc).__name__}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_limit


def _build_ccw_rotation_matrices(
    width: int,
    height: int,
    ccw_angle_deg: float,
) -> tuple[int, int, np.ndarray]:
    """Build (out_w, out_h, 3x3 forward_matrix) for counter-clockwise deskew rotation."""
    if abs(ccw_angle_deg) < 1e-6:
        return width, height, np.eye(3, dtype=np.float64)

    rad = math.radians(ccw_angle_deg)
    cos_a = math.cos(rad)
    sin_a = math.sin(rad)

    cx = width / 2.0
    cy = height / 2.0

    # Screen-space CCW rotation around origin: x' = x*cos + y*sin, y' = -x*sin + y*cos
    r_ccw = np.array(
        [
            [cos_a, sin_a, 0.0],
            [-sin_a, cos_a, 0.0],
            [0.0, 0.0, 1.0],
        ],
        dtype=np.float64,
    )
    t_to_origin = np.array(
        [[1.0, 0.0, -cx], [0.0, 1.0, -cy], [0.0, 0.0, 1.0]],
        dtype=np.float64,
    )

    centered_rot = r_ccw @ t_to_origin
    corners = np.array(
        [
            [0.0, width, width, 0.0],
            [0.0, 0.0, height, height],
            [1.0, 1.0, 1.0, 1.0],
        ],
        dtype=np.float64,
    )
    rot_corners = centered_rot @ corners
    min_x = float(rot_corners[0].min())
    max_x = float(rot_corners[0].max())
    min_y = float(rot_corners[1].min())
    max_y = float(rot_corners[1].max())

    out_w = max(1, math.ceil(max_x - min_x))
    out_h = max(1, math.ceil(max_y - min_y))

    t_to_out = np.array(
        [[1.0, 0.0, -min_x], [0.0, 1.0, -min_y], [0.0, 0.0, 1.0]],
        dtype=np.float64,
    )
    forward = t_to_out @ centered_rot
    return out_w, out_h, forward


def _otsu_threshold(gray: np.ndarray) -> int:
    """Compute Otsu binarization threshold on a uint8 grayscale array."""
    hist = np.bincount(gray.ravel(), minlength=256).astype(np.float64)
    total = float(gray.size)
    if total <= 0:
        return 128

    sum_all = float(np.dot(np.arange(256, dtype=np.float64), hist))
    sum_b = 0.0
    w_b = 0.0
    max_var = -1.0
    best_thresh = 128

    for t in range(256):
        w_b += hist[t]
        if w_b == 0.0:
            continue
        w_f = total - w_b
        if w_f == 0.0:
            break
        sum_b += float(t) * hist[t]
        m_b = sum_b / w_b
        m_f = (sum_all - sum_b) / w_f
        between_var = w_b * w_f * (m_b - m_f) ** 2
        if between_var > max_var:
            max_var = between_var
            best_thresh = t

    return best_thresh


def _projection_concentration_score(mask_img: Image.Image, angle_deg: float) -> float:
    """Score horizontal line sharpness after rotating binary foreground mask by angle_deg."""
    if abs(angle_deg) < 1e-6:
        arr = np.asarray(mask_img, dtype=np.float64)
    else:
        rotated = mask_img.rotate(
            angle_deg,
            resample=Image.Resampling.NEAREST,
            expand=True,
            fillcolor=0,
        )
        arr = np.asarray(rotated, dtype=np.float64)

    row_sums = arr.sum(axis=1)
    total = float(row_sums.sum())
    if total <= 0.0:
        return 0.0
    norm = row_sums / total
    return float(np.sum(norm * norm))


def estimate_deskew_angle_deg(
    image: Image.Image,
    *,
    max_skew_deg: float = 15.0,
    min_skew_deg: float = 0.35,
) -> float:
    """Estimate CCW rotation angle in degrees to straighten skewed text lines.

    Uses coarse-to-fine horizontal projection concentration (padding-invariant).
    Returns 0.0 when no confident skew above min_skew_deg is detected.
    """
    gray_img = image.convert("L")
    w, h = gray_img.size
    if max(w, h) > 640:
        scale = 640.0 / float(max(w, h))
        gray_img = gray_img.resize(
            (max(1, round(w * scale)), max(1, round(h * scale))),
            resample=Image.Resampling.BILINEAR,
        )

    gray_arr = np.asarray(gray_img, dtype=np.uint8)
    if gray_arr.size == 0 or int(gray_arr.max()) - int(gray_arr.min()) < 15:
        return 0.0

    thresh = _otsu_threshold(gray_arr)
    fg_mask = (gray_arr < thresh).astype(np.uint8)
    fg_ratio = float(fg_mask.mean())
    if fg_ratio < 0.002 or fg_ratio > 0.85:
        return 0.0

    mask_img = Image.fromarray(fg_mask * 255, mode="L")
    zero_score = _projection_concentration_score(mask_img, 0.0)
    if zero_score <= 0.0:
        return 0.0

    # Coarse grid: 1.0 degree steps
    coarse_angles = np.arange(-max_skew_deg, max_skew_deg + 0.01, 1.0)
    best_angle = 0.0
    best_score = zero_score
    for ang in coarse_angles:
        score = _projection_concentration_score(mask_img, float(ang))
        if score > best_score:
            best_score = score
            best_angle = float(ang)

    # Fine grid: 0.2 degree steps around best_angle
    fine_start = max(-max_skew_deg, best_angle - 1.0)
    fine_end = min(max_skew_deg, best_angle + 1.0)
    for ang in np.arange(fine_start, fine_end + 0.001, 0.2):
        score = _projection_concentration_score(mask_img, float(ang))
        if score > best_score:
            best_score = score
            best_angle = float(ang)

    # Ultra-fine grid: 0.05 degree steps
    uf_start = max(-max_skew_deg, best_angle - 0.2)
    uf_end = min(max_skew_deg, best_angle + 0.2)
    for ang in np.arange(uf_start, uf_end + 0.001, 0.05):
        score = _projection_concentration_score(mask_img, float(ang))
        if score > best_score:
            best_score = score
            best_angle = float(ang)

    if abs(best_angle) < min_skew_deg:
        return 0.0

    # Require meaningful improvement over unrotated baseline to avoid spurious tilts
    if best_score < zero_score * 1.03:
        return 0.0

    return round(best_angle, 3)


def preprocess_page_image(
    source: bytes | bytearray | Path | str | Image.Image,
    *,
    safety: ImageSafetyConfig | None = None,
    config: PreprocessConfig | None = None,
    forced_skew_deg: float | None = None,
) -> PreprocessedPage:
    """Apply safety validation, >2K downscale, deskew, and contrast enhancement.

    Stores exact forward and inverse 3x3 affine matrices so OCR bounding boxes map
    accurately back to original normalized [0.0, 1.0] page coordinates.
    """
    cfg = config or PreprocessConfig()
    img = load_safe_image(source, safety=safety)
    orig_w, orig_h = img.size

    # Step 1: >2K downscale into 1080p-2K budget
    long_edge = max(orig_w, orig_h)
    if long_edge > cfg.max_dimension:
        scale_factor = cfg.downscale_target_dim / float(long_edge)
        scaled_w = max(1, round(orig_w * scale_factor))
        scaled_h = max(1, round(orig_h * scale_factor))
        img = img.resize((scaled_w, scaled_h), resample=Image.Resampling.LANCZOS)
    else:
        scaled_w, scaled_h = orig_w, orig_h

    sx = scaled_w / float(orig_w)
    sy = scaled_h / float(orig_h)
    s_mat = np.array(
        [[sx, 0.0, 0.0], [0.0, sy, 0.0], [0.0, 0.0, 1.0]],
        dtype=np.float64,
    )

    # Step 2: Deskew estimation & exact affine rotation
    if forced_skew_deg is not None:
        ccw_angle = float(forced_skew_deg)
    elif cfg.enable_deskew:
        ccw_angle = estimate_deskew_angle_deg(
            img,
            max_skew_deg=cfg.max_skew_deg,
            min_skew_deg=cfg.min_skew_deg,
        )
    else:
        ccw_angle = 0.0

    proc_w, proc_h, r_mat = _build_ccw_rotation_matrices(scaled_w, scaled_h, ccw_angle)
    if abs(ccw_angle) >= 1e-6:
        r_inv = np.linalg.inv(r_mat)
        affine_coeffs = (
            float(r_inv[0, 0]),
            float(r_inv[0, 1]),
            float(r_inv[0, 2]),
            float(r_inv[1, 0]),
            float(r_inv[1, 1]),
            float(r_inv[1, 2]),
        )
        img = img.transform(
            (proc_w, proc_h),
            Image.Transform.AFFINE,
            data=affine_coeffs,
            resample=Image.Resampling.BICUBIC,
            fillcolor=(255, 255, 255),
        )

    # Step 3: Contrast normalization & mild sharpening (preserves geometry)
    if cfg.enable_contrast_normalization:
        extrema = img.getextrema()
        if isinstance(extrema[0], tuple):
            has_range = any(
                isinstance(ch, tuple) and ch[0] < ch[1] for ch in extrema
            )
        else:
            has_range = len(extrema) == 2 and extrema[0] < extrema[1]
        if has_range:
            img = ImageOps.autocontrast(img, cutoff=cfg.autocontrast_cutoff)

    if cfg.enable_sharpen:
        img = img.filter(ImageFilter.UnsharpMask(radius=1.0, percent=70, threshold=3))

    m_forward = r_mat @ s_mat
    m_inverse = np.linalg.inv(m_forward)

    transform = AffineTransform2D(
        original_width=orig_w,
        original_height=orig_h,
        processed_width=proc_w,
        processed_height=proc_h,
        scale_x=sx,
        scale_y=sy,
        skew_angle_deg=ccw_angle,
        forward_matrix=(
            (float(m_forward[0, 0]), float(m_forward[0, 1]), float(m_forward[0, 2])),
            (float(m_forward[1, 0]), float(m_forward[1, 1]), float(m_forward[1, 2])),
            (float(m_forward[2, 0]), float(m_forward[2, 1]), float(m_forward[2, 2])),
        ),
        inverse_matrix=(
            (float(m_inverse[0, 0]), float(m_inverse[0, 1]), float(m_inverse[0, 2])),
            (float(m_inverse[1, 0]), float(m_inverse[1, 1]), float(m_inverse[1, 2])),
            (float(m_inverse[2, 0]), float(m_inverse[2, 1]), float(m_inverse[2, 2])),
        ),
    )

    logger.info(
        "ocr.preprocess orig=%dx%d proc=%dx%d scale=(%.4f,%.4f) deskew_deg=%.3f",
        orig_w,
        orig_h,
        proc_w,
        proc_h,
        sx,
        sy,
        ccw_angle,
    )
    return PreprocessedPage(image=img, transform=transform)


def map_quad_to_normalized_bbox(
    quad: tuple[tuple[float, float], ...] | list[tuple[float, float]],
    transform: AffineTransform2D,
) -> BBoxNormalized:
    """Map polygon points in preprocessed pixel coordinates back to [0.0, 1.0] original page."""
    if not quad:
        raise ValueError("quad must contain at least one point")

    inv = transform.inverse_matrix
    xs: list[float] = []
    ys: list[float] = []

    for px, py in quad:
        ox = inv[0][0] * px + inv[0][1] * py + inv[0][2]
        oy = inv[1][0] * px + inv[1][1] * py + inv[1][2]
        nx = max(0.0, min(1.0, ox / float(transform.original_width)))
        ny = max(0.0, min(1.0, oy / float(transform.original_height)))
        xs.append(nx)
        ys.append(ny)

    x0 = min(xs)
    x1 = max(xs)
    y0 = min(ys)
    y1 = max(ys)
    return BBoxNormalized(
        x0=round(x0, 6),
        y0=round(y0, 6),
        x1=round(max(x0, x1), 6),
        y1=round(max(y0, y1), 6),
    )


def map_rect_to_normalized_bbox(
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    transform: AffineTransform2D,
) -> BBoxNormalized:
    """Map an axis-aligned rectangle in preprocessed pixels back to [0.0, 1.0] original page."""
    quad = ((x0, y0), (x1, y0), (x1, y1), (x0, y1))
    return map_quad_to_normalized_bbox(quad, transform)

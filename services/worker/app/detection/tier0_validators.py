"""Tier-0 deterministic Indian & global PII validators.

All validators here run purely deterministically on CPU with zero network calls
and zero raw-PII logging. Devanagari digits (U+0966..U+096F) are normalized 1:1
to ASCII digits so character offsets remain exact on the original input string.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
from collections.abc import Callable
from typing import Any, Final

from app.detection.models import EntityType, RawDetectionMatch

phonenumbers: Any | None
try:
    import phonenumbers as _phonenumbers  # type: ignore[import-not-found]

    phonenumbers = _phonenumbers
except ImportError:  # pragma: no cover - optional runtime fallback
    phonenumbers = None

# ---------------------------------------------------------------------------
# Constants & Checksum Tables
# ---------------------------------------------------------------------------

DEVANAGARI_TO_ASCII: Final[dict[int, int]] = str.maketrans("०१२३४५६७८९", "0123456789")

_VERHOEFF_D: Final[tuple[tuple[int, ...], ...]] = (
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

_VERHOEFF_P: Final[tuple[tuple[int, ...], ...]] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: Final[tuple[int, ...]] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_GSTIN_ALPHABET: Final[str] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_GSTIN_CHAR_TO_VAL: Final[dict[str, int]] = {
    ch: idx for idx, ch in enumerate(_GSTIN_ALPHABET)
}

VALID_GST_STATE_CODES: Final[frozenset[str]] = frozenset(
    {f"{code:02d}" for code in range(1, 39)} | {"97", "99"}
)

PAN_TAXPAYER_CODES: Final[frozenset[str]] = frozenset("PCHFATBLJG")

KNOWN_UPI_HANDLES: Final[frozenset[str]] = frozenset(
    {
        "abfspay",
        "airtel",
        "airtelpaymentsbank",
        "apl",
        "aubank",
        "axisb",
        "axisbank",
        "axl",
        "bandhan",
        "barodampay",
        "boi",
        "bom",
        "cbin",
        "citi",
        "cnrb",
        "cub",
        "dbs",
        "dcb",
        "dlb",
        "equitas",
        "fbl",
        "federal",
        "freecharge",
        "hdfcbank",
        "hsbc",
        "ibl",
        "icici",
        "idbi",
        "idfcbank",
        "ikwik",
        "indianbank",
        "indus",
        "iob",
        "jio",
        "jkb",
        "jupiteraxis",
        "karb",
        "kbl",
        "kotak",
        "kvb",
        "mahb",
        "nsdl",
        "okaxis",
        "okhdfcbank",
        "okicici",
        "oksbi",
        "paytm",
        "pingpay",
        "pnb",
        "postbank",
        "rapl",
        "rbl",
        "sbi",
        "sc",
        "sib",
        "slice",
        "srcb",
        "svc",
        "timecosmos",
        "tjsb",
        "tmb",
        "uboi",
        "uco",
        "ujjivan",
        "unionbank",
        "upi",
        "waaxis",
        "wahdfcbank",
        "waicici",
        "wasbi",
        "ybl",
        "yesbank",
    }
)

# ---------------------------------------------------------------------------
# Compiled Patterns
# ---------------------------------------------------------------------------

_AADHAAR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z])([2-9][0-9]{3}(?:[ \-\u00a0]?[0-9]{4}){2})(?![0-9A-Za-z])"
)
_PAN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Z0-9])([A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z])(?![A-Z0-9])"
)
_GSTIN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Z0-9])([0-9]{2}[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])(?![A-Z0-9])"
)
_IFSC_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Z0-9])"
)
_UPI_VPA_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z0-9]{1,31})(?![A-Za-z0-9.-])"
)
_IN_MOBILE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z])((?:\+91[\s\-\u00a0]?|91[\s\-\u00a0]|0)?(?:[6-9][0-9]{4}[\s\-\u00a0]?[0-9]{5}|[6-9][0-9]{2}[\s\-\u00a0]?[0-9]{3}[\s\-\u00a0]?[0-9]{4}|[6-9][0-9]{9}))(?![0-9A-Za-z])"
)
_CREDIT_CARD_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z])([2-68][0-9]{3}(?:[ \-\u00a0]?[0-9]{4}){2,3}[0-9]{0,3}|3[47][0-9]{2}[ \-\u00a0]?[0-9]{6}[ \-\u00a0]?[0-9]{5}|[2-68][0-9]{12,18})(?![0-9A-Za-z])"
)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9._%+-])"
)
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Za-z.])((?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})(?![0-9A-Za-z.])"
)
_IPV6_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Fa-f:])([0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*)(?![0-9A-Fa-f:])"
)
_API_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"sk-ant-[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}"
    r"|sk-[A-Za-z0-9]{20,}"
    r"|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|rzp_(?:live|test)_[A-Za-z0-9]{14,}"
    r"|(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])"
)

_CREDIT_CARD_IIN_PREFIXES: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"^4\d{12}(?:\d{3})?(?:\d{3})?$"),
    re.compile(r"^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$"),
    re.compile(r"^3[47]\d{13}$"),
    re.compile(r"^3(?:0[0-5]|[68]\d)\d{11,13}$"),
    re.compile(r"^(?:6011|65\d{2}|64[4-9]\d|622\d)\d{12,15}$"),
    re.compile(r"^(?:60|65|81|82|508)\d{14,17}$"),
)


# ---------------------------------------------------------------------------
# Normalization & Checksum Primitives
# ---------------------------------------------------------------------------


def normalize_devanagari_digits(text: str) -> str:
    """Translate Devanagari digits (U+0966..U+096F) 1:1 to ASCII digits."""
    return text.translate(DEVANAGARI_TO_ASCII)


def _strip_separators(value: str) -> str:
    return re.sub(r"[\s\-\u00a0]", "", value)


def verhoeff_checksum(digits: str) -> int:
    """Compute Verhoeff dihedral D5 checksum residue (0 means valid)."""
    if not digits or not digits.isdigit():
        raise ValueError("Verhoeff input must contain only ASCII digits")
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c


def verhoeff_validate(digits: str) -> bool:
    """Return True if ``digits`` passes the Verhoeff D5 checksum."""
    clean = _strip_separators(normalize_devanagari_digits(digits))
    if not clean or not clean.isdigit():
        return False
    return verhoeff_checksum(clean) == 0


def verhoeff_generate(prefix_digits: str) -> str:
    """Return a valid Verhoeff check digit for ``prefix_digits``."""
    clean = _strip_separators(normalize_devanagari_digits(prefix_digits))
    if not clean or not clean.isdigit():
        raise ValueError("Verhoeff prefix must contain only digits")
    c = 0
    for idx, ch in enumerate(reversed(clean)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def luhn_validate(digits: str) -> bool:
    """Return True if ``digits`` passes the standard mod-10 Luhn checksum."""
    clean = _strip_separators(normalize_devanagari_digits(digits))
    if len(clean) < 2 or not clean.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(clean)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def gstin_check_digit(prefix_14: str) -> str:
    """Compute the 15th mod-36 check character for a 14-char GSTIN prefix."""
    clean = prefix_14.strip().upper()
    if len(clean) != 14:
        raise ValueError("GSTIN prefix must be exactly 14 characters")
    total = 0
    for idx, ch in enumerate(clean):
        val = _GSTIN_CHAR_TO_VAL.get(ch)
        if val is None:
            raise ValueError("Invalid character in GSTIN prefix")
        factor = 1 if idx % 2 == 0 else 2
        product = val * factor
        total += (product // 36) + (product % 36)
    check_code = (36 - (total % 36)) % 36
    return _GSTIN_ALPHABET[check_code]


# ---------------------------------------------------------------------------
# Single-Value Deterministic Validators
# ---------------------------------------------------------------------------


def validate_aadhaar(value: str) -> bool:
    """Validate 12-digit Aadhaar: starts with 2-9 and passes Verhoeff D5."""
    clean = _strip_separators(normalize_devanagari_digits(value))
    if len(clean) != 12 or not clean.isdigit():
        return False
    if clean[0] not in "23456789":
        return False
    if len(set(clean)) == 1:
        return False
    return verhoeff_validate(clean)


def validate_pan(value: str) -> bool:
    """Validate 10-char PAN including 4th-char taxpayer status code."""
    clean = value.strip().upper()
    if len(clean) != 10:
        return False
    return bool(_PAN_RE.fullmatch(clean))


def validate_gstin(value: str) -> bool:
    """Validate 15-char GSTIN: valid state code, embedded PAN, Z, mod-36 check digit."""
    clean = value.strip().upper()
    if len(clean) != 15 or not _GSTIN_RE.fullmatch(clean):
        return False
    if clean[:2] not in VALID_GST_STATE_CODES:
        return False
    if not validate_pan(clean[2:12]):
        return False
    if clean[13] != "Z":
        return False
    return clean[14] == gstin_check_digit(clean[:14])


def validate_ifsc(value: str) -> bool:
    """Validate 11-char RBI IFSC code: 4 alpha + '0' + 6 alnum (not all zeros)."""
    clean = value.strip().upper()
    if len(clean) != 11 or not _IFSC_RE.fullmatch(clean):
        return False
    return clean[5:] != "000000"


def validate_upi_vpa(value: str, *, allow_unknown_handle: bool = False) -> bool:
    """Validate UPI VPA (no dot-TLD domain; known PSP handle unless relaxed)."""
    clean = value.strip()
    if not _UPI_VPA_RE.fullmatch(clean):
        return False
    _, handle = clean.split("@", 1)
    if "." in handle:
        return False
    if allow_unknown_handle:
        return True
    return handle.lower() in KNOWN_UPI_HANDLES


def validate_indian_mobile(value: str) -> bool:
    """Validate Indian mobile (+91 / 91 / 0 / bare 10-digit starting 6-9)."""
    norm = normalize_devanagari_digits(value).strip()
    if not _IN_MOBILE_RE.fullmatch(norm):
        return False
    digits = re.sub(r"\D", "", norm)
    if digits.startswith("91") and len(digits) == 12:
        national = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        national = digits[1:]
    elif len(digits) == 10:
        national = digits
    else:
        return False
    if len(national) != 10 or national[0] not in "6789":
        return False
    if len(set(national)) == 1:
        return False
    if phonenumbers is not None:
        try:
            parsed = phonenumbers.parse(f"+91{national}", "IN")
            if not phonenumbers.is_possible_number(parsed):
                return False
        except phonenumbers.NumberParseException:
            return False
    return True


def validate_credit_card(value: str) -> bool:
    """Validate payment card IIN prefix + length (13-19) + Luhn checksum."""
    clean = _strip_separators(normalize_devanagari_digits(value))
    if not (13 <= len(clean) <= 19) or not clean.isdigit():
        return False
    if len(set(clean)) == 1:
        return False
    if not any(pat.match(clean) for pat in _CREDIT_CARD_IIN_PREFIXES):
        return False
    return luhn_validate(clean)


def validate_email(value: str) -> bool:
    """Validate standard email address (must contain domain with TLD)."""
    return bool(_EMAIL_RE.fullmatch(value.strip()))


def validate_ip_address(value: str) -> bool:
    """Validate IPv4 or IPv6 address using stdlib ipaddress."""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _decode_b64url_json(segment: str) -> dict[str, object] | None:
    padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def validate_jwt(value: str) -> bool:
    """Validate JWT structure and verify base64url JSON header and payload."""
    clean = value.strip()
    if not _JWT_RE.fullmatch(clean):
        return False
    parts = clean.split(".")
    if len(parts) != 3:
        return False
    header = _decode_b64url_json(parts[0])
    payload = _decode_b64url_json(parts[1])
    return header is not None and payload is not None


# ---------------------------------------------------------------------------
# Masking & HMAC Primitives (Zero Raw PII Output)
# ---------------------------------------------------------------------------


def mask_aadhaar(value: str) -> str:
    """Format Aadhaar strictly per UIDAI masking spec: ``XXXX XXXX 1234``."""
    clean = _strip_separators(normalize_devanagari_digits(value))
    last4 = clean[-4:] if len(clean) >= 4 else "XXXX"
    return f"XXXX XXXX {last4}"


def mask_entity_value(entity_type: str, raw_value: str) -> str:
    """Produce a safe zero-PII masked preview string for ``DetectedEntityCandidate``."""
    norm = normalize_devanagari_digits(raw_value).strip()
    etype = entity_type.upper()

    if etype == EntityType.AADHAAR:
        return mask_aadhaar(norm)
    if etype == EntityType.PAN:
        clean = norm.upper()
        return f"XXXXXX{clean[-4:]}" if len(clean) >= 4 else "XXXXXXXXXX"
    if etype == EntityType.GSTIN:
        clean = norm.upper()
        return f"XXXXXXXXXXX{clean[-4:]}" if len(clean) >= 4 else "XXXXXXXXXXXXXXX"
    if etype == EntityType.IFSC:
        clean = norm.upper()
        return f"XXXXXXX{clean[-4:]}" if len(clean) >= 4 else "XXXXXXXXXXX"
    if etype == EntityType.UPI_VPA:
        if "@" in norm:
            _, handle = norm.split("@", 1)
            return f"***@{handle.lower()}"
        return "***@upi"
    if etype == EntityType.IN_MOBILE:
        digits = re.sub(r"\D", "", norm)
        return f"+91 XXXXXX{digits[-4:]}" if len(digits) >= 4 else "+91 XXXXXXXXXX"
    if etype == EntityType.CREDIT_CARD:
        digits = _strip_separators(norm)
        return f"XXXX XXXX XXXX {digits[-4:]}" if len(digits) >= 4 else "XXXX XXXX XXXX XXXX"
    if etype == EntityType.EMAIL:
        if "@" in norm:
            _, domain = norm.split("@", 1)
            return f"***@{domain.lower()}"
        return "***@***"
    if etype == EntityType.IP_ADDRESS:
        if "." in norm:
            octets = norm.split(".")
            if len(octets) == 4:
                return f"{octets[0]}.xxx.xxx.{octets[3]}"
        return "xxxx:...:xxxx"
    if etype == EntityType.API_KEY:
        if len(norm) > 10:
            return f"{norm[:4]}****{norm[-4:]}"
        return "****"
    if etype == EntityType.JWT:
        return "eyJ***.eyJ***.***"

    # Generic / ML NER categories (PERSON_NAME, ADDRESS, ORGANIZATION, etc.)
    if len(norm) >= 6:
        return f"{norm[0]}***"
    return "***"


def canonicalize_for_hmac(entity_type: str, raw_value: str) -> str:
    """Canonicalize an entity value so formatting variants yield the same HMAC."""
    norm = normalize_devanagari_digits(raw_value).strip()
    etype = entity_type.upper()
    if etype in {EntityType.AADHAAR, EntityType.CREDIT_CARD}:
        return _strip_separators(norm)
    if etype == EntityType.IN_MOBILE:
        digits = re.sub(r"\D", "", norm)
        return digits[-10:] if len(digits) >= 10 else digits
    if etype in {EntityType.PAN, EntityType.GSTIN, EntityType.IFSC}:
        return norm.upper()
    if etype in {EntityType.EMAIL, EntityType.UPI_VPA}:
        return norm.lower()
    return norm


def compute_value_hmac(entity_type: str, raw_value: str, hmac_key: bytes | str) -> str:
    """Compute keyed SHA-256 HMAC over canonicalized value (no raw PII stored)."""
    key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    canonical = f"{entity_type.upper()}:{canonicalize_for_hmac(entity_type, raw_value)}"
    return hmac.new(key_bytes, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Tier-0 Scanner
# ---------------------------------------------------------------------------


def _canonical_mobile(raw: str) -> str:
    digits = re.sub(r"\D", "", normalize_devanagari_digits(raw))
    return digits[-10:] if len(digits) >= 10 else digits


class Tier0Detector:
    """Deterministic Tier-0 scanner for Indian & global structured PII/secrets."""

    def scan(self, text: str) -> list[RawDetectionMatch]:
        """Scan ``text`` and return all validated Tier-0 candidate matches."""
        if not text:
            return []

        norm_text = normalize_devanagari_digits(text)
        matches: list[RawDetectionMatch] = []

        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_GSTIN_RE,
            validator=validate_gstin,
            entity_type=EntityType.GSTIN,
            detector_source="tier0_gstin_mod36",
            base_confidence=0.98,
            has_checksum=True,
            priority_tier=4,
            canonicalizer=lambda s: s.strip().upper(),
        )
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_AADHAAR_RE,
            validator=validate_aadhaar,
            entity_type=EntityType.AADHAAR,
            detector_source="tier0_aadhaar_verhoeff",
            base_confidence=0.96,
            has_checksum=True,
            priority_tier=4,
            canonicalizer=_strip_separators,
        )
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_CREDIT_CARD_RE,
            validator=validate_credit_card,
            entity_type=EntityType.CREDIT_CARD,
            detector_source="tier0_cc_luhn",
            base_confidence=0.95,
            has_checksum=True,
            priority_tier=4,
            canonicalizer=_strip_separators,
        )
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_JWT_RE,
            validator=validate_jwt,
            entity_type=EntityType.JWT,
            detector_source="tier0_jwt_json",
            base_confidence=0.99,
            has_checksum=True,
            priority_tier=4,
            canonicalizer=lambda s: s.strip(),
        )
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_PAN_RE,
            validator=validate_pan,
            entity_type=EntityType.PAN,
            detector_source="tier0_pan_regex",
            base_confidence=0.93,
            has_checksum=False,
            priority_tier=3,
            canonicalizer=lambda s: s.strip().upper(),
        )
        self._scan_ifsc(text, norm_text, matches)
        self._scan_upi_vpa(text, norm_text, matches)
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_IN_MOBILE_RE,
            validator=validate_indian_mobile,
            entity_type=EntityType.IN_MOBILE,
            detector_source="tier0_in_mobile",
            base_confidence=0.90,
            has_checksum=False,
            priority_tier=3,
            canonicalizer=_canonical_mobile,
        )
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_EMAIL_RE,
            validator=validate_email,
            entity_type=EntityType.EMAIL,
            detector_source="tier0_email_regex",
            base_confidence=0.95,
            has_checksum=False,
            priority_tier=3,
            canonicalizer=lambda s: s.strip().lower(),
        )
        self._scan_ips(text, norm_text, matches)
        self._collect_matches(
            matches=matches,
            original_text=text,
            norm_text=norm_text,
            pattern=_API_KEY_RE,
            validator=lambda s: True,
            entity_type=EntityType.API_KEY,
            detector_source="tier0_api_key",
            base_confidence=0.98,
            has_checksum=False,
            priority_tier=3,
            canonicalizer=lambda s: s.strip(),
        )
        return matches

    @staticmethod
    def _collect_matches(
        *,
        matches: list[RawDetectionMatch],
        original_text: str,
        norm_text: str,
        pattern: re.Pattern[str],
        validator: Callable[[str], bool],
        entity_type: EntityType,
        detector_source: str,
        base_confidence: float,
        has_checksum: bool,
        priority_tier: int,
        canonicalizer: Callable[[str], str],
    ) -> None:
        for m in pattern.finditer(norm_text):
            val = m.group(1)
            if not validator(val):
                continue
            start, end = m.span(1)
            matches.append(
                RawDetectionMatch(
                    entity_type=entity_type.value,
                    detector_source=detector_source,
                    char_start=start,
                    char_end=end,
                    confidence=base_confidence,
                    raw_value=original_text[start:end],
                    canonical_value=canonicalizer(val),
                    has_checksum=has_checksum,
                    priority_tier=priority_tier,
                )
            )

    @staticmethod
    def _scan_ifsc(
        original_text: str, norm_text: str, matches: list[RawDetectionMatch]
    ) -> None:
        for m in _IFSC_RE.finditer(norm_text):
            val = m.group(1)
            if not validate_ifsc(val):
                continue
            start, end = m.span(1)
            has_digit_branch = any(ch.isdigit() for ch in val[5:])
            conf = 0.90 if has_digit_branch else 0.65
            matches.append(
                RawDetectionMatch(
                    entity_type=EntityType.IFSC.value,
                    detector_source="tier0_ifsc_regex",
                    char_start=start,
                    char_end=end,
                    confidence=conf,
                    raw_value=original_text[start:end],
                    canonical_value=val.upper(),
                    has_checksum=False,
                    priority_tier=3,
                    metadata={"alpha_only_branch": not has_digit_branch},
                )
            )

    @staticmethod
    def _scan_upi_vpa(
        original_text: str, norm_text: str, matches: list[RawDetectionMatch]
    ) -> None:
        for m in _UPI_VPA_RE.finditer(norm_text):
            val = m.group(1)
            _, handle = val.split("@", 1)
            known_handle = handle.lower() in KNOWN_UPI_HANDLES
            if not validate_upi_vpa(val, allow_unknown_handle=True):
                continue
            start, end = m.span(1)
            matches.append(
                RawDetectionMatch(
                    entity_type=EntityType.UPI_VPA.value,
                    detector_source="tier0_upi_vpa",
                    char_start=start,
                    char_end=end,
                    confidence=0.93 if known_handle else 0.62,
                    raw_value=original_text[start:end],
                    canonical_value=val.lower(),
                    has_checksum=False,
                    priority_tier=3 if known_handle else 2,
                    metadata={"known_psp_handle": known_handle},
                )
            )

    @staticmethod
    def _scan_ips(
        original_text: str, norm_text: str, matches: list[RawDetectionMatch]
    ) -> None:
        for m in _IPV4_RE.finditer(norm_text):
            val = m.group(1)
            start, end = m.span(1)
            if start > 0 and norm_text[start - 1] in "vV":
                continue
            if not validate_ip_address(val):
                continue
            matches.append(
                RawDetectionMatch(
                    entity_type=EntityType.IP_ADDRESS.value,
                    detector_source="tier0_ipv4",
                    char_start=start,
                    char_end=end,
                    confidence=0.88,
                    raw_value=original_text[start:end],
                    canonical_value=val,
                    has_checksum=False,
                    priority_tier=3,
                )
            )

        for m in _IPV6_RE.finditer(norm_text):
            val = m.group(1)
            if val.count(":") < 2 or not validate_ip_address(val):
                continue
            start, end = m.span(1)
            matches.append(
                RawDetectionMatch(
                    entity_type=EntityType.IP_ADDRESS.value,
                    detector_source="tier0_ipv6",
                    char_start=start,
                    char_end=end,
                    confidence=0.90,
                    raw_value=original_text[start:end],
                    canonical_value=str(ipaddress.IPv6Address(val)),
                    has_checksum=False,
                    priority_tier=3,
                )
            )


def scan_tier0(text: str) -> list[RawDetectionMatch]:
    """Convenience function to run ``Tier0Detector().scan(text)``."""
    return Tier0Detector().scan(text)

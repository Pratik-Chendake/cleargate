"""TOTP Multi-Factor Authentication (pyotp) with mandatory owner/admin policy."""

from __future__ import annotations

from datetime import UTC, datetime

import pyotp

from app.tenancy.rbac import PRIVILEGED_MFA_ROLES, Role, normalize_role

DEFAULT_TOTP_ISSUER = "PrivacyWorkspace"
DEFAULT_TOTP_INTERVAL_SECONDS = 30
DEFAULT_TOTP_VALID_WINDOW = 1


class TOTPService:
    """RFC 6238 TOTP MFA service with replay-step protection."""

    def __init__(
        self,
        *,
        issuer_name: str = DEFAULT_TOTP_ISSUER,
        interval: int = DEFAULT_TOTP_INTERVAL_SECONDS,
        valid_window: int = DEFAULT_TOTP_VALID_WINDOW,
    ) -> None:
        self.issuer_name = issuer_name
        self.interval = interval
        self.valid_window = valid_window

    @staticmethod
    def generate_secret() -> str:
        """Generate a 160-bit Base32 TOTP shared secret."""
        return pyotp.random_base32(length=32)

    def provisioning_uri(self, *, secret: str, account_email: str) -> str:
        totp = pyotp.TOTP(secret, interval=self.interval)
        return totp.provisioning_uri(name=account_email, issuer_name=self.issuer_name)

    def verify_code(
        self,
        *,
        secret: str,
        code: str,
        last_used_step: int | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, int | None]:
        """Verify a 6-digit TOTP code and reject same-step/older replays.

        Returns ``(is_valid, matched_time_step)``.
        """
        cleaned = code.strip().replace(" ", "")
        if len(cleaned) != 6 or not cleaned.isdigit():
            return False, None

        ref_time = now or datetime.now(UTC)
        totp = pyotp.TOTP(secret, interval=self.interval)
        base_step = int(ref_time.timestamp() // self.interval)

        for offset in range(-self.valid_window, self.valid_window + 1):
            candidate_step = base_step + offset
            if candidate_step < 0:
                continue
            step_time = datetime.fromtimestamp(candidate_step * self.interval, tz=UTC)
            if totp.verify(cleaned, for_time=step_time, valid_window=0):
                if last_used_step is not None and candidate_step <= last_used_step:
                    return False, None
                return True, candidate_step
        return False, None

    @staticmethod
    def is_mfa_mandatory_for_role(role: Role | str | None) -> bool:
        """Return True for roles that require TOTP MFA (owner, admin)."""
        if role is None:
            return False
        return normalize_role(role) in PRIVILEGED_MFA_ROLES

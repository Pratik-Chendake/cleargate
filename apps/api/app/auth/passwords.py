"""Argon2id password hashing and constant-time verification."""

from __future__ import annotations

from argon2 import PasswordHasher as Argon2Hasher
from argon2 import Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.auth.exceptions import AuthError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Pre-computed dummy hash used to equalize timing when login email does not exist.
_DUMMY_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$"
    "c29tZXNhbHQxMjM0NTY3OA$9s7x8Q2qL9bW4F2vZ6nP0X1mK8cR3tY5uH7jD4aB1eE"
)


class PasswordService:
    """OWASP-aligned Argon2id password hasher and validator."""

    def __init__(
        self,
        *,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 4,
        hash_len: int = 32,
        salt_len: int = 16,
    ) -> None:
        self._hasher = Argon2Hasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
            type=Type.ID,
        )
        self._dummy_hash = self._hasher.hash("DummyPassword-TimingEqualizer-9876!")

    @staticmethod
    def validate_password_policy(password: str) -> None:
        """Enforce length and character sanity bounds before Argon2id hashing."""
        if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
            raise AuthError(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.",
                code="AUTH_WEAK_PASSWORD",
                status_code=422,
            )
        if len(password) > MAX_PASSWORD_LENGTH:
            raise AuthError(
                f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.",
                code="AUTH_PASSWORD_TOO_LONG",
                status_code=422,
            )
        if not password.strip():
            raise AuthError(
                "Password cannot be blank whitespace.",
                code="AUTH_WEAK_PASSWORD",
                status_code=422,
            )

    def hash_password(self, password: str) -> str:
        self.validate_password_policy(password)
        return self._hasher.hash(password)

    def verify_password(self, hashed_password: str, candidate_password: str) -> bool:
        if not hashed_password or not candidate_password or len(candidate_password) > MAX_PASSWORD_LENGTH:
            return False
        try:
            return bool(self._hasher.verify(hashed_password, candidate_password))
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False

    def dummy_verify(self, candidate_password: str) -> None:
        """Run Argon2id verification on a dummy hash to prevent user enumeration timing leaks."""
        try:
            self._hasher.verify(self._dummy_hash, candidate_password[:MAX_PASSWORD_LENGTH])
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            pass

    def needs_rehash(self, hashed_password: str) -> bool:
        try:
            return bool(self._hasher.check_needs_rehash(hashed_password))
        except InvalidHashError:
            return True

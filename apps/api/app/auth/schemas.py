"""Pydantic v2 request and response schemas for /auth endpoints."""

from __future__ import annotations

from uuid import UUID

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)


class RegisterResponse(BaseModel):
    user_id: UUID
    email_verified: bool = False
    verification_email_sent: bool = True


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=2048)


class VerifyEmailResponse(BaseModel):
    user_id: UUID
    email_verified: bool = True


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, min_length=6, max_length=12)
    org_id: UUID | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    user_id: UUID
    org_id: UUID | None = None
    role: str | None = None
    mfa_verified: bool
    mfa_enrollment_required: bool = False


class MFAEnrollResponse(BaseModel):
    secret: str
    provisioning_uri: str
    issuer: str


class MFAVerifyRequest(BaseModel):
    totp_code: str = Field(min_length=6, max_length=12)


class MFAVerifyResponse(BaseModel):
    mfa_enabled: bool = True
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    mfa_verified: bool = True

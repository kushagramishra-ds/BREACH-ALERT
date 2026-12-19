"""Auth schemas (contract outline; real auth lands in Milestone 4)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: str
    email: str  # full in detail; never log this
    plan: Literal["free", "family"]
    created_at: datetime


class RegisterResponse(BaseModel):
    user: UserResponse


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=16, max_length=200)
    new_password: str = Field(min_length=12, max_length=128)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class PasswordResetRequested(BaseModel):
    accepted: bool = True
    dev_reset_token: str | None = None  # only outside production with mock email


class RegisterAccepted(BaseModel):
    """Identical for new and existing addresses; the outcome is only ever sent to the address owner."""
    accepted: bool = True
    dev_verification_token: str | None = None  # only outside production with mock email


class EmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class EmailVerifyConfirm(BaseModel):
    token: str = Field(min_length=16, max_length=200)
    # Set at confirmation, so a password someone else submitted when pre-registering this address is discarded.
    password: str = Field(min_length=12, max_length=128)


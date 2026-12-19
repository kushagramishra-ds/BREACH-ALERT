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

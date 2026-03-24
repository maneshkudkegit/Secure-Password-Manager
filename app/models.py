"""Pydantic request / response models for the API."""

from __future__ import annotations

from pydantic import BaseModel, Field


# ── Requests ──────────────────────────────────────────────────────────────────

class PasswordCheckRequest(BaseModel):
    password: str = Field(
        ...,
        min_length=1,
        max_length=1025,
        description="Password to validate.",
    )


class PasswordGenerateRequest(BaseModel):
    length: int = Field(
        default=16,
        ge=12,
        le=128,
        description="Desired password length.",
    )
    no_symbols: bool = Field(
        default=False,
        description="Exclude special characters if True.",
    )


class SlackSendRequest(BaseModel):
    password: str = Field(
        ...,
        min_length=1,
        max_length=1025,
        description="Password to send to Slack.",
    )


# ── Responses ─────────────────────────────────────────────────────────────────

class PasswordCheckResponse(BaseModel):
    is_strong: bool
    errors: list[str]
    breach: dict | None = None


class PasswordGenerateResponse(BaseModel):
    password: str
    length: int


class SlackSendResponse(BaseModel):
    success: bool
    error: str | None = None

"""Breach-intelligence provider adapters behind a common interface."""

from __future__ import annotations

from backend.app.providers.base import (
    BreachProvider,
    LookupOutcome,
    LookupRequest,
    LookupResult,
    NormalizedBreach,
)
from backend.app.providers.hibp import HibpProvider
from backend.app.providers.mock import MockProvider
from backend.app.providers.pwned_passwords import PwnedPasswordsClient


def get_provider(mode: str | None = None) -> BreachProvider:
    """Build the configured provider (BREACHALERT_PROVIDER_MODE)."""
    if mode is None:
        from backend.app.core.config import get_settings

        mode = get_settings().provider_mode
    mode = mode.lower()
    if mode == "mock":
        return MockProvider.from_fixture()
    if mode == "hibp":
        from backend.app.providers.hibp import HibpProvider

        return HibpProvider.from_settings()
    raise ValueError(f"unknown provider mode: {mode!r}")


__all__ = [
    "BreachProvider",
    "HibpProvider",
    "LookupOutcome",
    "LookupRequest",
    "LookupResult",
    "MockProvider",
    "NormalizedBreach",
    "PwnedPasswordsClient",
    "get_provider",
]

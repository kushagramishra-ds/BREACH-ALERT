"""Provider-neutral breach lookup types and the BreachProvider interface.

Every adapter (mock, HIBP, ...) converts its own wire format into these types.
Nothing outside an adapter may depend on provider-specific fields.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional, Protocol, runtime_checkable


class LookupOutcome(str, enum.Enum):
    """Distinct outcomes of one provider lookup.

    Only MATCH and NO_MATCH are successful lookups. Every other outcome is a
    failure and must never clear existing exposure state.
    """

    MATCH = "match"                    # provider returned one or more breaches
    NO_MATCH = "no_match"              # provider contract says "no publicly disclosable match"
    RATE_LIMITED = "rate_limited"      # retry after retry_after_seconds
    UNAVAILABLE = "unavailable"        # provider declared temporary unavailability (e.g. 503)
    UNAUTHORIZED = "unauthorized"      # bad/missing API key (401) - configuration problem
    FORBIDDEN = "forbidden"            # key lacks permission / blocked (403)
    BAD_REQUEST = "bad_request"        # provider rejected our request (400)
    MALFORMED = "malformed"            # response body did not match the adapter contract
    TIMEOUT = "timeout"                # no response within the bounded timeout
    UPSTREAM_ERROR = "upstream_error"  # unexpected status (other 4xx/5xx)
    CONSENT_REQUIRED = "consent_required"  # user has not opted in to sharing their email with the provider

    @property
    def is_success(self) -> bool:
        return self in (LookupOutcome.MATCH, LookupOutcome.NO_MATCH)

    @property
    def is_retryable(self) -> bool:
        """Transient failures worth a bounded retry. Config errors are not."""
        return self in (
            LookupOutcome.RATE_LIMITED,
            LookupOutcome.UNAVAILABLE,
            LookupOutcome.TIMEOUT,
            LookupOutcome.UPSTREAM_ERROR,
        )


@dataclass(frozen=True)
class NormalizedBreach:
    """Provider breach metadata. Dates are the provider's, kept separate from
    BreachAlert's own first_seen_at. Never contains leaked credential contents."""

    name: str
    breach_date: Optional[str]
    added_date: Optional[str]
    data_classes: tuple[str, ...] = ()


@dataclass(frozen=True)
class LookupRequest:
    """What an adapter needs for one lookup. Adapters pick the field they use:
    the mock keys on watch_id; a live adapter sends the email server-side."""

    watch_id: str
    email: str
    # Explicit opt-in to sending the full address to an external provider.
    # Adapters that transmit the address (HIBP direct lookup) refuse without it.
    consent_to_share_email: bool = False


@dataclass(frozen=True)
class LookupResult:
    outcome: LookupOutcome
    provider: str
    breaches: tuple[NormalizedBreach, ...] = ()
    retry_after_seconds: Optional[int] = None
    http_status: Optional[int] = None
    # Safe, non-sensitive diagnostic (never includes emails, keys or bodies).
    detail: str = ""
    # True when the data is simulated (fixtures / mocked HTTP), never a real breach result.
    simulated: bool = False
    extra: dict = field(default_factory=dict, compare=False)


@runtime_checkable
class BreachProvider(Protocol):
    """Interface every breach-intelligence adapter implements."""

    name: str

    def lookup(self, request: LookupRequest) -> LookupResult:
        """Look up one address. Must not raise for provider/transport failures;
        those are returned as failure outcomes."""
        ...

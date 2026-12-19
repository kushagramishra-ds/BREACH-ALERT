"""Offline fixture provider for fixtures/provider_responses.json.

The fixture envelope is a teaching contract, NOT the HIBP wire format:
    {"email_id": str, "http_status": int, "breaches": [...], "retry_after_seconds": int}

Status interpretation for this adapter:
    200 -> MATCH (or NO_MATCH if the breach list is empty)
    404 -> NO_MATCH  (this adapter's contract defines 404 as "no public match")
    429 -> RATE_LIMITED (retry_after_seconds required, non-negative int)
    503 -> UNAVAILABLE
    400 -> BAD_REQUEST, 401 -> UNAUTHORIZED, 403 -> FORBIDDEN
    anything else -> UPSTREAM_ERROR
Malformed envelopes -> MALFORMED. Test-only key "simulate_timeout": true -> TIMEOUT.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from backend.app.providers.base import (
    LookupOutcome,
    LookupRequest,
    LookupResult,
    NormalizedBreach,
)

PROVIDER_NAME = "mock"

_STATUS_FAILURES = {
    400: LookupOutcome.BAD_REQUEST,
    401: LookupOutcome.UNAUTHORIZED,
    403: LookupOutcome.FORBIDDEN,
    503: LookupOutcome.UNAVAILABLE,
}


class _Malformed(ValueError):
    pass


def _parse_breach(raw: Any) -> NormalizedBreach:
    if not isinstance(raw, dict):
        raise _Malformed("breach entry is not an object")
    name = raw.get("Name")
    if not isinstance(name, str) or not name.strip():
        raise _Malformed("breach entry missing Name")
    classes = raw.get("DataClasses", [])
    if not isinstance(classes, list) or not all(isinstance(c, str) for c in classes):
        raise _Malformed("DataClasses must be a list of strings")
    for key in ("BreachDate", "AddedDate"):
        if raw.get(key) is not None and not isinstance(raw.get(key), str):
            raise _Malformed(f"{key} must be a string")
    # Unknown extra fields are tolerated and ignored.
    return NormalizedBreach(
        name=name.strip(),
        breach_date=raw.get("BreachDate"),
        added_date=raw.get("AddedDate"),
        data_classes=tuple(classes),
    )


def interpret_envelope(envelope: Any) -> LookupResult:
    """Convert one fixture envelope into a normalized LookupResult. Never raises."""

    def fail(outcome: LookupOutcome, detail: str, status: int | None = None) -> LookupResult:
        return LookupResult(outcome=outcome, provider=PROVIDER_NAME, http_status=status, detail=detail, simulated=True)

    if not isinstance(envelope, dict):
        return fail(LookupOutcome.MALFORMED, "envelope is not an object")
    if envelope.get("simulate_timeout") is True:
        return fail(LookupOutcome.TIMEOUT, "simulated timeout")

    status = envelope.get("http_status")
    if not isinstance(status, int) or isinstance(status, bool):
        return fail(LookupOutcome.MALFORMED, "missing integer http_status")

    if status == 200:
        raw = envelope.get("breaches")
        if not isinstance(raw, list):
            return fail(LookupOutcome.MALFORMED, "200 without breaches list", status)
        try:
            breaches = tuple(_parse_breach(b) for b in raw)
        except _Malformed as exc:
            return fail(LookupOutcome.MALFORMED, str(exc), status)
        # De-duplicate by name, preserving first occurrence.
        seen: dict[str, NormalizedBreach] = {}
        for b in breaches:
            seen.setdefault(b.name, b)
        breaches = tuple(seen.values())
        outcome = LookupOutcome.MATCH if breaches else LookupOutcome.NO_MATCH
        return LookupResult(outcome=outcome, provider=PROVIDER_NAME, breaches=breaches, http_status=status, simulated=True)

    if status == 404:
        return LookupResult(
            outcome=LookupOutcome.NO_MATCH,
            provider=PROVIDER_NAME,
            http_status=status,
            simulated=True,
            detail="no publicly disclosable match (not proof of never breached)",
        )

    if status == 429:
        retry = envelope.get("retry_after_seconds")
        if not isinstance(retry, int) or isinstance(retry, bool) or retry < 0:
            return fail(LookupOutcome.MALFORMED, "429 without valid retry_after_seconds", status)
        return LookupResult(
            outcome=LookupOutcome.RATE_LIMITED,
            provider=PROVIDER_NAME,
            retry_after_seconds=retry,
            http_status=status,
            simulated=True,
        )

    if status in _STATUS_FAILURES:
        return fail(_STATUS_FAILURES[status], f"provider returned {status}", status)
    return fail(LookupOutcome.UPSTREAM_ERROR, f"unexpected provider status {status}", status)


class MockProvider:
    """Scripted provider: each watch_id has an ordered list of envelopes.

    Successive lookups for the same watch_id return successive envelopes; after
    the last one, the last envelope repeats. Unknown watch_ids return NO_MATCH.
    Deterministic and offline.
    """

    name = PROVIDER_NAME
    simulated = True  # fixture data, never real breach results

    def __init__(self, envelopes: Iterable[dict[str, Any]]) -> None:
        self._script: dict[str, list[Any]] = defaultdict(list)
        for env in envelopes:
            key = env.get("email_id") if isinstance(env, dict) else None
            if isinstance(key, str):
                self._script[key].append(env)
        self._cursor: dict[str, int] = defaultdict(int)

    @classmethod
    def from_fixture(cls, relative_path: str = "fixtures/provider_responses.json") -> "MockProvider":
        from starter.core import load_fixture

        return cls(load_fixture(relative_path))

    def lookup(self, request: LookupRequest) -> LookupResult:
        script = self._script.get(request.watch_id)
        if not script:
            return LookupResult(outcome=LookupOutcome.NO_MATCH, provider=self.name, detail="no scripted response", simulated=True)
        idx = min(self._cursor[request.watch_id], len(script) - 1)
        self._cursor[request.watch_id] += 1
        return interpret_envelope(script[idx])

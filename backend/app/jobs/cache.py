"""Lookup result cache.

Keys use the keyed HMAC digest of the email, never the address. Only successful
lookups (match / no_match) are cached; failures never are. Simulated and real
results live in separate keys so mocked data can never be served as real.
"""

from __future__ import annotations

import json
from typing import Callable, Optional

from backend.app.providers.base import LookupOutcome, LookupResult, NormalizedBreach


def _default_digest(email: str) -> str:
    from backend.app.core.security import email_digest

    return email_digest(email)


class LookupCache:
    def __init__(self, client, ttl_seconds: int = 3600, digest_fn: Callable[[str], str] = _default_digest) -> None:
        self._r = client
        self._ttl = ttl_seconds
        self._digest = digest_fn

    def _key(self, provider: str, simulated: bool, email: str) -> str:
        return f"ba:cache:lookup:{provider}:{'sim' if simulated else 'real'}:{self._digest(email)}"

    def get(self, provider: str, simulated: bool, email: str) -> Optional[LookupResult]:
        raw = self._r.get(self._key(provider, simulated, email))
        if raw is None:
            return None
        try:
            d = json.loads(raw)
            return LookupResult(
                outcome=LookupOutcome(d["outcome"]),
                provider=d["provider"],
                breaches=tuple(
                    NormalizedBreach(b["name"], b["breach_date"], b["added_date"], tuple(b["data_classes"]))
                    for b in d["breaches"]
                ),
                http_status=d.get("http_status"),
                detail="cached",
                simulated=bool(d["simulated"]),
                extra={"cached": True},
            )
        except (ValueError, KeyError, TypeError):
            self._r.delete(self._key(provider, simulated, email))  # corrupt entry: drop it
            return None

    def put(self, email: str, result: LookupResult, simulated: Optional[bool] = None) -> bool:
        """`simulated` overrides result.simulated so get/put always agree with the provider's flag."""
        if not result.outcome.is_success:
            return False
        payload = {
            "outcome": result.outcome.value,
            "provider": result.provider,
            "simulated": result.simulated,
            "http_status": result.http_status,
            "breaches": [
                {"name": b.name, "breach_date": b.breach_date, "added_date": b.added_date,
                 "data_classes": list(b.data_classes)}
                for b in result.breaches
            ],
        }
        self._r.set(self._key(result.provider, result.simulated if simulated is None else simulated, email), json.dumps(payload), ex=self._ttl)
        return True

    def invalidate(self, provider: str, simulated: bool, email: str) -> None:
        self._r.delete(self._key(provider, simulated, email))

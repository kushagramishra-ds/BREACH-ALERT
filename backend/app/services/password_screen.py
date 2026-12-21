"""Breached-password screening (Pwned Passwords k-anonymity range API).

Only the first 5 hex characters of the password's SHA-1 leave the process; the plaintext and the full hash
never do, are never logged and never stored. The range response (public data, count > 0 rows only) is cached
in Redis by prefix, compressed, with a short TTL and an hourly write budget, so an attacker submitting random
passwords cannot grow Redis without bound (Redis runs with noeviction because it also holds the job queue).

Policy: a hit rejects the password; any failure (timeout, 5xx, malformed answer, Redis trouble) fails OPEN, so a
third-party outage can never block sign-up or account recovery. Failures are logged by class only.
"""

from __future__ import annotations

import json
import logging
import time
import zlib
from typing import Optional

import redis as redis_lib

from backend.app.providers.pwned_passwords import PwnedPasswordsClient, sha1_hex

log = logging.getLogger("breachalert.password_screen")
KEY = "ba:pwned:range:"
BUDGET_KEY = "ba:pwned:budget:"


class PasswordScreen:
    def __init__(self, client: Optional[PwnedPasswordsClient], redis=None, *, ttl_seconds: int = 21600,
                 write_budget_per_hour: int = 5000) -> None:
        self._client, self._r = client, redis
        self._ttl, self._budget = ttl_seconds, write_budget_per_hour

    @property
    def enabled(self) -> bool:
        return self._client is not None

    def _cached(self, prefix: str) -> Optional[dict[str, int]]:
        if self._r is None:
            return None
        try:
            raw = self._r.get(KEY + prefix)
            return json.loads(zlib.decompress(raw)) if raw else None
        except (redis_lib.RedisError, zlib.error, ValueError) as exc:
            log.warning("pwned-password cache read failed: %s", type(exc).__name__)
            return None

    def _store(self, prefix: str, found: dict[str, int]) -> None:
        if self._r is None:
            return
        try:
            bucket = BUDGET_KEY + str(int(time.time() // 3600))
            used = self._r.incr(bucket)
            if used == 1:
                self._r.expire(bucket, 7200)
            if used > self._budget:  # skip caching, still answer from the live result
                if used == self._budget + 1:
                    log.warning("pwned-password cache write budget exhausted for this hour")
                return
            self._r.set(KEY + prefix, zlib.compress(json.dumps(found).encode()), ex=self._ttl)
        except redis_lib.RedisError as exc:
            log.warning("pwned-password cache write failed: %s", type(exc).__name__)

    def is_compromised(self, password: str) -> Optional[bool]:
        """True = appears in known breaches, False = not found, None = could not tell (callers fail open)."""
        if self._client is None:
            return None
        digest = sha1_hex(password)
        prefix, suffix = digest[:5], digest[5:]
        found = self._cached(prefix)
        if found is None:
            found = self._client.fetch_range(prefix)
            if found is None:
                log.warning("pwned-password check unavailable; allowing the password (fail open)")
                return None
            self._store(prefix, found)
        return suffix in found

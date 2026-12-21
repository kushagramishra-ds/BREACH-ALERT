"""Pwned Passwords range API client (k-anonymity). Docs consulted 2026-12-20.

GET {base}/range/{first 5 hex chars of SHA-1}; lines are `SUFFIX:COUNT`;
`Add-Padding: true` pads with count-0 rows, which are discarded. No key, no rate limit.

Privacy rules enforced here:
- Only the 5-character prefix ever leaves the process.
- Prefer `check_sha1()`: callers (e.g. the browser) hash first so the backend never
  sees plaintext. `check_password()` hashes in memory for tools/tests and never
  stores or logs the password.
- Failures are returned as ERROR, never as "not pwned".
"""

from __future__ import annotations

import enum
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

import httpx

_SHA1_RE = re.compile(r"^[0-9A-Fa-f]{40}$")


class PasswordCheckOutcome(str, enum.Enum):
    PWNED = "pwned"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass(frozen=True)
class PasswordCheckResult:
    outcome: PasswordCheckOutcome
    count: int = 0
    simulated: bool = False
    detail: str = ""


def sha1_hex(password: str) -> str:
    # SHA-1 is required by the Pwned Passwords protocol, not used for storage.
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324


class PwnedPasswordsClient:
    def __init__(
        self,
        *,
        base_url: str = "https://api.pwnedpasswords.com",
        user_agent: str = "BreachAlert/1.0",
        timeout_seconds: float = 10.0,
        client: Optional[httpx.Client] = None,
        simulated: bool = False,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._user_agent = user_agent
        self._simulated = simulated
        self._client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=False)

    def _res(self, outcome: PasswordCheckOutcome, count: int = 0, detail: str = "") -> PasswordCheckResult:
        return PasswordCheckResult(outcome, count, self._simulated, detail)

    def fetch_range(self, prefix: str) -> Optional[dict[str, int]]:
        """`{SUFFIX: count}` for a 5-char prefix (padding rows dropped), or None on any failure."""
        if not re.fullmatch(r"[0-9A-Fa-f]{5}", prefix or ""):
            return None
        try:
            resp = self._client.get(
                f"{self._base_url}/range/{prefix.upper()}",
                headers={"Add-Padding": "true", "user-agent": self._user_agent},
            )
        except httpx.HTTPError:  # timeouts and transport errors alike
            return None
        if resp.status_code != 200:
            return None
        out: dict[str, int] = {}
        for line in resp.text.splitlines():
            cand, sep, count = line.strip().partition(":")
            if not sep:
                continue
            try:
                n = int(count)
            except ValueError:
                return None  # malformed: never read as "not pwned"
            if n > 0:  # count 0 == padding
                out[cand.upper()] = n
        return out

    def check_sha1(self, sha1: str) -> PasswordCheckResult:
        if not isinstance(sha1, str) or not _SHA1_RE.match(sha1):
            return self._res(PasswordCheckOutcome.ERROR, detail="invalid SHA-1 hash")
        sha1 = sha1.upper()
        found = self.fetch_range(sha1[:5])
        if found is None:
            return self._res(PasswordCheckOutcome.ERROR, detail="range lookup failed")
        n = found.get(sha1[5:], 0)
        return self._res(PasswordCheckOutcome.PWNED, n) if n else self._res(PasswordCheckOutcome.NOT_FOUND)

    def check_password(self, password: str) -> PasswordCheckResult:
        return self.check_sha1(sha1_hex(password))

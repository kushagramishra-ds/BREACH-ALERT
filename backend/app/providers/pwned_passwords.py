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

    def check_sha1(self, sha1: str) -> PasswordCheckResult:
        if not isinstance(sha1, str) or not _SHA1_RE.match(sha1):
            return self._res(PasswordCheckOutcome.ERROR, detail="invalid SHA-1 hash")
        sha1 = sha1.upper()
        prefix, suffix = sha1[:5], sha1[5:]
        try:
            resp = self._client.get(
                f"{self._base_url}/range/{prefix}",
                headers={"Add-Padding": "true", "user-agent": self._user_agent},
            )
        except httpx.TimeoutException:
            return self._res(PasswordCheckOutcome.ERROR, detail="request timed out")
        except httpx.HTTPError:
            return self._res(PasswordCheckOutcome.ERROR, detail="transport error")
        if resp.status_code != 200:
            return self._res(PasswordCheckOutcome.ERROR, detail=f"provider returned {resp.status_code}")
        for line in resp.text.splitlines():
            cand, sep, count = line.strip().partition(":")
            if not sep or cand.upper() != suffix:
                continue
            try:
                n = int(count)
            except ValueError:
                return self._res(PasswordCheckOutcome.ERROR, detail="malformed response line")
            if n > 0:  # count 0 == padding
                return self._res(PasswordCheckOutcome.PWNED, n)
        return self._res(PasswordCheckOutcome.NOT_FOUND)

    def check_password(self, password: str) -> PasswordCheckResult:
        return self.check_sha1(sha1_hex(password))

"""Have I Been Pwned API v3 adapter (breached-account, direct email lookup).

Docs consulted 2026-12-20: https://haveibeenpwned.com/API/v3
- GET {base}/breachedAccount/{email}?truncateResponse=false  (URL-encoded single segment)
- Requires `hibp-api-key` (Core/Pro/High RPM plan) and a descriptive `user-agent`.
- 200 breaches | 400 bad address | 401 missing/invalid key | 403 no UA / no access
  | 404 no publicly disclosable match (NOT proof of never breached)
  | 429 rate limited (Retry-After may be absent) | 503 down or Cloudflare challenge.
- Direct lookup sends the full address to HIBP: it is refused unless the caller
  passes explicit user consent. The k-anonymity email endpoint is deliberately not used.

Server-side only. The API key and email never appear in logs, details or exceptions.
HTTP is injectable (httpx.Client) so tests use httpx.MockTransport, no network.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Optional
from urllib.parse import quote

import httpx

from backend.app.providers.base import (
    LookupOutcome,
    LookupRequest,
    LookupResult,
    NormalizedBreach,
)

from backend.app.core.logging import silence_http_client_logs

# Applied at import so the guarantee holds even when configure_logging() was not called.
silence_http_client_logs()

PROVIDER_NAME = "hibp"
MAX_RETRY_AFTER_SECONDS = 3600


def _parse_retry_after(value: Optional[str], default: int) -> int:
    """Retry-After is delta-seconds or an HTTP date. Clamp; fall back to default."""
    if value:
        value = value.strip()
        try:
            seconds = int(value)
        except ValueError:
            try:
                when = parsedate_to_datetime(value)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                seconds = int((when - datetime.now(timezone.utc)).total_seconds())
            except (TypeError, ValueError):
                return default
        return max(1, min(seconds, MAX_RETRY_AFTER_SECONDS))
    return default


def _parse_breach(raw: Any) -> NormalizedBreach:
    if not isinstance(raw, dict):
        raise ValueError("entry not an object")
    name = raw.get("Name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("entry missing Name")
    classes = raw.get("DataClasses", [])
    if not isinstance(classes, list) or not all(isinstance(c, str) for c in classes):
        raise ValueError("bad DataClasses")
    for key in ("BreachDate", "AddedDate"):
        if raw.get(key) is not None and not isinstance(raw[key], str):
            raise ValueError(f"bad {key}")
    # Extra HIBP fields (Title, PwnCount, flags, ...) are tolerated and dropped.
    return NormalizedBreach(
        name=name.strip(),
        breach_date=raw.get("BreachDate"),
        added_date=raw.get("AddedDate"),
        data_classes=tuple(dict.fromkeys(classes)),
    )


class HibpProvider:
    name = PROVIDER_NAME

    def __init__(
        self,
        api_key: Optional[str],
        user_agent: str,
        *,
        base_url: str = "https://haveibeenpwned.com/api/v3",
        timeout_seconds: float = 10.0,
        default_retry_after_seconds: int = 60,
        client: Optional[httpx.Client] = None,
        simulated: bool = False,
    ) -> None:
        self._api_key = api_key.strip() if api_key else None
        self._user_agent = user_agent.strip()
        self._base_url = base_url.rstrip("/")
        self._default_retry = default_retry_after_seconds
        # simulated=True marks results produced through a mocked transport.
        self._simulated = simulated
        # No redirects: never follow the key to another host.
        self._client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=False)

    @classmethod
    def from_settings(cls, settings: Any = None, client: Optional[httpx.Client] = None) -> "HibpProvider":
        if settings is None:
            from backend.app.core.config import get_settings

            settings = get_settings()
        return cls(
            settings.hibp_api_key,
            settings.hibp_user_agent,
            base_url=settings.hibp_base_url,
            timeout_seconds=settings.hibp_timeout_seconds,
            default_retry_after_seconds=settings.hibp_default_retry_after_seconds,
            client=client,
        )

    @property
    def simulated(self) -> bool:
        return self._simulated

    def __repr__(self) -> str:  # never expose the key
        return f"HibpProvider(base_url={self._base_url!r}, api_key={'set' if self._api_key else 'missing'})"

    def _result(self, outcome: LookupOutcome, detail: str = "", status: Optional[int] = None, **kw: Any) -> LookupResult:
        return LookupResult(
            outcome=outcome, provider=PROVIDER_NAME, http_status=status,
            detail=detail, simulated=self._simulated, **kw,
        )

    def lookup(self, request: LookupRequest) -> LookupResult:
        if not request.consent_to_share_email:
            return self._result(LookupOutcome.CONSENT_REQUIRED, "user has not opted in to sharing email with HIBP")
        if not self._api_key:
            return self._result(LookupOutcome.UNAUTHORIZED, "HIBP API key not configured")
        email = request.email.strip()
        if not email:
            return self._result(LookupOutcome.BAD_REQUEST, "empty email")

        url = f"{self._base_url}/breachedAccount/{quote(email, safe='')}"
        headers = {
            "hibp-api-key": self._api_key,
            "user-agent": self._user_agent,
            "accept": "application/json",
        }
        try:
            resp = self._client.get(url, params={"truncateResponse": "false"}, headers=headers)
        except httpx.TimeoutException:
            return self._result(LookupOutcome.TIMEOUT, "request timed out")
        except httpx.HTTPError:
            # Fixed text: httpx error messages can embed the URL (and so the email).
            return self._result(LookupOutcome.UPSTREAM_ERROR, "transport error")

        status = resp.status_code
        if status == 200:
            return self._interpret_200(resp)
        if status == 404:
            return self._result(
                LookupOutcome.NO_MATCH,
                "no publicly disclosable match (not proof of never breached)", status,
            )
        if status == 429:
            retry = _parse_retry_after(resp.headers.get("retry-after"), self._default_retry)
            return self._result(LookupOutcome.RATE_LIMITED, "rate limited", status, retry_after_seconds=retry)
        if status == 503:
            return self._result(LookupOutcome.UNAVAILABLE, "provider unavailable", status)
        mapping = {400: LookupOutcome.BAD_REQUEST, 401: LookupOutcome.UNAUTHORIZED, 403: LookupOutcome.FORBIDDEN}
        if status in mapping:
            return self._result(mapping[status], f"provider returned {status}", status)
        return self._result(LookupOutcome.UPSTREAM_ERROR, f"unexpected provider status {status}", status)

    def _interpret_200(self, resp: httpx.Response) -> LookupResult:
        ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype and ctype != "application/json":
            return self._result(LookupOutcome.MALFORMED, "unexpected content type", 200)
        try:
            data = resp.json()
        except ValueError:
            return self._result(LookupOutcome.MALFORMED, "body is not valid JSON", 200)
        if not isinstance(data, list):
            return self._result(LookupOutcome.MALFORMED, "expected a list of breaches", 200)
        try:
            parsed = [_parse_breach(b) for b in data]
        except ValueError as exc:
            return self._result(LookupOutcome.MALFORMED, f"invalid breach entry: {exc}", 200)
        unique = tuple({b.name: b for b in reversed(parsed)}.values())[::-1] if parsed else ()
        outcome = LookupOutcome.MATCH if unique else LookupOutcome.NO_MATCH
        return self._result(outcome, "", 200, breaches=unique)

"""Delivery adapters. Mock is the default; Brevo (email) and Twilio (SMS) need env credentials.

Real adapters use fixed error strings only, so no address, key or response body can leak
into the database or logs. httpx loggers are already held at WARNING (providers/hibp.py).
"""

from __future__ import annotations

from typing import Optional

import html
import re

import httpx

from backend.app.core.logging import silence_http_client_logs
from backend.app.notifications.base import Message, SendResult, Sender

silence_http_client_logs()


class MockSender:
    """Records messages in memory instead of sending. Safe for local demos and tests."""

    simulated = True

    def __init__(self, channel: str) -> None:
        self.channel = channel
        self.sent: list[Message] = []
        self.fail_next: list[SendResult] = []  # scripted failures, consumed in order

    def send(self, message: Message) -> SendResult:
        if self.fail_next:
            return self.fail_next.pop(0)
        self.sent.append(message)
        return SendResult(ok=True)


def _classify(status: int) -> SendResult:
    if 200 <= status < 300:
        return SendResult(ok=True)
    if status == 429 or status >= 500:
        return SendResult(ok=False, retryable=True, error=f"provider status {status}")
    if status in (401, 403):  # bad/unauthorised key or unverified sender: an operator must fix configuration
        return SendResult(ok=False, retryable=False, error=f"provider rejected credentials or sender ({status})")
    return SendResult(ok=False, retryable=False, error=f"provider rejected request ({status})")


class _HttpSender:
    simulated = False

    def __init__(self, client: Optional[httpx.Client], timeout: float = 10.0) -> None:
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=False)

    def _post(self, url: str, classify=None, **kw) -> SendResult:
        try:
            resp = self._client.post(url, **kw)
            return classify(resp) if classify else _classify(resp.status_code)
        except httpx.TimeoutException:
            return SendResult(ok=False, retryable=True, error="request timed out")
        except httpx.HTTPError:
            return SendResult(ok=False, retryable=True, error="transport error")


BREVO_URL = "https://api.brevo.com/v3/smtp/email"  # fixed: the key is only ever sent to this host
_CODE = re.compile(r"^[a-z_]{3,40}$")


def _classify_brevo(resp: httpx.Response) -> SendResult:
    """Brevo answers 201 (sent) or 202 (scheduled). Only the short machine `code` of an error body is surfaced (and only if
    it looks like one); the free-text `message` can echo addresses, so it is never read into logs or the database."""
    st = resp.status_code
    if 200 <= st < 300:
        return SendResult(ok=True)
    if st == 429 or st >= 500:
        return SendResult(ok=False, retryable=True, error=f"provider status {st}")
    if st in (401, 403):  # bad key, key lacks permission, calling IP not on Brevo's authorised list, or sender not valid
        return SendResult(ok=False, retryable=False, error=f"provider rejected credentials, IP or sender ({st})")
    if st == 402:
        return SendResult(ok=False, retryable=False, error="provider account out of credits or over plan limit (402)")
    code = ""
    try:
        c = resp.json().get("code")
        code = f": {c}" if isinstance(c, str) and _CODE.match(c) else ""
    except Exception:  # noqa: BLE001
        pass
    return SendResult(ok=False, retryable=False, error=f"provider rejected request ({st}{code})")


class BrevoSender(_HttpSender):
    """Brevo transactional email API (POST /v3/smtp/email, `api-key` header).

    Brevo documents no per-message switch for click tracking or link rewriting, so this adapter cannot turn it off;
    see docs/security.md. What it does: sends no HTML anchors (URLs are plain text), opts the recipient out of open/click
    tracking consent and asks for no open pixel (the latter is honoured on Enterprise plans only)."""

    channel = "email"

    def __init__(self, api_key: str, from_address: str, from_name: str = "BreachAlert", client: Optional[httpx.Client] = None) -> None:
        super().__init__(client)
        self._key, self._from, self._name = api_key, from_address, from_name

    def __repr__(self) -> str:
        return "BrevoSender(api_key=***)"

    def send(self, m: Message) -> SendResult:
        safe = html.escape(m.body).replace("\n", "<br>\n")  # URLs stay plain text: nothing for a link rewriter to wrap
        return self._post(
            BREVO_URL,
            classify=_classify_brevo,
            headers={"api-key": self._key, "accept": "application/json"},
            json={
                "sender": {"name": self._name, "email": self._from},
                "to": [{"email": m.to, "contactPixelTrackingConsent": False, "removeTrackingPixel": True}],
                "subject": m.subject,
                "textContent": m.body,
                "htmlContent": f"<html><body><p>{safe}</p></body></html>",
            },
        )


class TwilioSender(_HttpSender):
    channel = "sms"

    def __init__(self, account_sid: str, auth_token: str, from_number: str, client: Optional[httpx.Client] = None) -> None:
        super().__init__(client)
        self._sid, self._token, self._from = account_sid, auth_token, from_number

    def __repr__(self) -> str:
        return "TwilioSender(auth_token=***)"

    def send(self, m: Message) -> SendResult:
        return self._post(
            f"https://api.twilio.com/2010-04-01/Accounts/{self._sid}/Messages.json",
            auth=(self._sid, self._token),
            data={"To": m.to, "From": self._from, "Body": m.body},
        )


def build_senders(settings) -> dict[str, Sender]:
    """Pick adapters from config. Real providers without credentials are a startup error,
    never a silent fallback to mock."""
    if settings.email_provider == "brevo":
        if not settings.brevo_api_key:
            raise ValueError("BREACHALERT_EMAIL_PROVIDER=brevo requires BREACHALERT_BREVO_API_KEY")
        email: Sender = BrevoSender(settings.brevo_api_key, settings.email_from, settings.email_from_name)
    elif settings.email_provider == "mock":
        email = MockSender("email")
    else:
        raise ValueError(f"unknown email provider {settings.email_provider!r}")
    if settings.sms_provider == "twilio":
        if not (settings.twilio_account_sid and settings.twilio_auth_token and settings.twilio_from_number):
            raise ValueError("BREACHALERT_SMS_PROVIDER=twilio requires account sid, auth token and from number")
        sms: Sender = TwilioSender(settings.twilio_account_sid, settings.twilio_auth_token, settings.twilio_from_number)
    elif settings.sms_provider == "mock":
        sms = MockSender("sms")
    else:
        raise ValueError(f"unknown sms provider {settings.sms_provider!r}")
    return {"email": email, "sms": sms}

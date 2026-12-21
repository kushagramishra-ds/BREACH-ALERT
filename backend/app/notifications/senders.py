"""Delivery adapters. Mock is the default; SendGrid/Twilio need optional env credentials.

Real adapters use fixed error strings only, so no address, key or response body can leak
into the database or logs. httpx loggers are already held at WARNING (providers/hibp.py).
"""

from __future__ import annotations

from typing import Optional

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

    def _post(self, url: str, **kw) -> SendResult:
        try:
            return _classify(self._client.post(url, **kw).status_code)
        except httpx.TimeoutException:
            return SendResult(ok=False, retryable=True, error="request timed out")
        except httpx.HTTPError:
            return SendResult(ok=False, retryable=True, error="transport error")


class SendGridSender(_HttpSender):
    channel = "email"

    def __init__(self, api_key: str, from_address: str, client: Optional[httpx.Client] = None) -> None:
        super().__init__(client)
        self._key, self._from = api_key, from_address

    def __repr__(self) -> str:
        return "SendGridSender(api_key=***)"

    def send(self, m: Message) -> SendResult:
        return self._post(
            "https://api.sendgrid.com/v3/mail/send",
            headers={"Authorization": f"Bearer {self._key}"},
            json={
                "personalizations": [{"to": [{"email": m.to}]}],
                "from": {"email": self._from},
                "subject": m.subject,
                "content": [{"type": "text/plain", "value": m.body}],
                # Links carry single-use tokens: never route them through SendGrid's click-tracking redirector.
                "tracking_settings": {"click_tracking": {"enable": False, "enable_text": False},
                                      "open_tracking": {"enable": False}},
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
    if settings.email_provider == "sendgrid":
        if not settings.sendgrid_api_key:
            raise ValueError("BREACHALERT_EMAIL_PROVIDER=sendgrid requires BREACHALERT_SENDGRID_API_KEY")
        email: Sender = SendGridSender(settings.sendgrid_api_key, settings.email_from)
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

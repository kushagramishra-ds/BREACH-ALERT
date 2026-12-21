"""Delivery types shared by all channels."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class Message:
    channel: str  # "email" | "sms"
    to: str = field(repr=False)  # destination never appears in repr/logs
    body: str = field(repr=False)
    idempotency_key: str
    subject: str = ""


@dataclass(frozen=True)
class SendResult:
    ok: bool
    retryable: bool = False
    error: str = ""  # short fixed text; never provider bodies, addresses or keys


class Sender(Protocol):
    channel: str
    simulated: bool

    def send(self, message: Message) -> SendResult: ...

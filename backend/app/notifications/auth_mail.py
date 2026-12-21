"""Delivery of account mail (confirmation, reset, notices) with retries, outcome logging and health state.

These messages are sent straight from a background task (no outbox row), so this wrapper is what stops a
provider failure from vanishing silently. Logs carry only the message kind and fixed reason strings: never the
address, the link/token, the body or any credential (adapters return fixed error text, see senders.py).
"""

from __future__ import annotations

import logging
import threading
import time

from backend.app.notifications.base import Message, Sender

log = logging.getLogger("breachalert.auth_mail")
RETRY_DELAYS = (0.5, 2.0)  # seconds between attempts: 3 attempts in total


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.consecutive_failures = 0
        self.last_failure_at: float | None = None
        self.last_success_at: float | None = None


state = _State()


def deliver(sender: Sender, message: Message, kind: str) -> bool:
    """Send with bounded retries for transient failures. Never raises; returns whether it was delivered."""
    result = None
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            result = sender.send(message)
        except Exception as exc:  # noqa: BLE001  adapters should not raise, but a mail failure must never surface to the user
            log.error("auth mail %s: sender raised %s", kind, type(exc).__name__)
            result = None
            break
        if result.ok:
            with state.lock:
                state.consecutive_failures, state.last_success_at = 0, time.time()
            log.info("auth mail %s sent", kind)
            return True
        if not result.retryable or attempt == len(RETRY_DELAYS):
            break
        time.sleep(RETRY_DELAYS[attempt])
    with state.lock:
        state.consecutive_failures += 1
        state.last_failure_at = time.time()
    reason = result.error if result is not None else "sender error"
    log.error("auth mail %s NOT delivered: %s", kind, reason)  # config errors (401/403) are visible here for operators
    return False


def health() -> dict:
    with state.lock:
        return {"status": "degraded" if state.consecutive_failures >= 3 else "ok",
                "consecutive_failures": state.consecutive_failures}

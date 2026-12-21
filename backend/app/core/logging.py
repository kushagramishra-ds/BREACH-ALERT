"""Structured logging with secret/PII redaction helpers."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_SECRET_RE = re.compile(
    r"(api[_-]?key|authorization|token|secret|password)\s*[:=]\s*\S+",
    flags=re.IGNORECASE,
)


def redact(value: Any) -> Any:
    """Best-effort redaction for log payloads."""
    if isinstance(value, str):
        value = _SECRET_RE.sub(r"\1=[REDACTED]", value)
        value = _EMAIL_RE.sub("[REDACTED_EMAIL]", value)
        return value
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items() if k.lower() not in {"password", "token", "api_key"}}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        if record.exc_info:
            payload["error"] = redact(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def silence_http_client_logs() -> None:
    """httpx/httpcore log full request URLs at INFO/DEBUG. For HIBP lookups the URL
    contains the user's email address, so these loggers must stay above INFO."""
    for name in ("httpx", "httpcore", "urllib3", "hpack", "h2"):  # any HTTP stack may log URLs or headers at DEBUG
        logging.getLogger(name).setLevel(logging.WARNING)


def configure_logging(level: str = "INFO") -> None:
    silence_http_client_logs()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())

"""Tests never reach the real Pwned Passwords service; tests that exercise screening switch it on with a mocked transport."""

import contextlib
import logging

import pytest


@pytest.fixture(autouse=True)
def _no_external_password_screening(monkeypatch):
    monkeypatch.setenv("BREACHALERT_PWNED_PASSWORDS_ENABLED", "false")
    from backend.app.core import config
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


class _AppLogs(logging.Handler):
    """create_app() replaces the root handlers (JSON logging), which drops pytest's caplog handler; attach after it."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(f"{record.levelname} {record.name} {record.getMessage()}")

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @contextlib.contextmanager
    def at_level(self, level=logging.INFO, logger=None):
        root = logging.getLogger()
        old = root.level
        root.addHandler(self)
        root.setLevel(min(old, level) if old else level)
        try:
            yield self
        finally:
            root.removeHandler(self)
            root.setLevel(old)


@pytest.fixture
def applogs():
    h = _AppLogs()
    yield h
    logging.getLogger().removeHandler(h)

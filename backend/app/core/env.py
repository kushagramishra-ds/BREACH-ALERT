"""Load a local .env into os.environ at process start (existing variables win)."""

from __future__ import annotations

from pathlib import Path

from dotenv import dotenv_values
import os


def load_env(path: str | Path = ".env") -> None:
    for key, value in dotenv_values(path).items():
        if value is not None and key not in os.environ:
            os.environ[key] = value

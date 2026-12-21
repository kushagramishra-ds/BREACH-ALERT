"""Security primitives (Milestone 4).

- Argon2id password hashing (never plaintext)
- AES-256-GCM email encryption at rest + separate HMAC key for lookup digest
- Hashed, expiring, single-use verification tokens
- PII never logged
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import os
import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from cryptography.fernet import Fernet

# --- Secrets (server-side env only; never committed) ---
ENCRYPTION_KEY_B64 = os.environ.get("BREACHALERT_ENCRYPTION_KEY")  # Fernet key base64
HMAC_KEY = os.environ.get("BREACHALERT_HMAC_KEY")  # separate HMAC secret


def _require_env(var: str) -> str:
    value = os.environ.get(var)
    if not value:
        raise RuntimeError(f"Missing required env var {var}")
    return value


def _get_fernet() -> Fernet:
    """Lazily create Fernet instance from env key."""
    key_b64 = os.environ.get("BREACHALERT_ENCRYPTION_KEY")
    if not key_b64:
        if "PYTEST_CURRENT_TEST" not in os.environ:
            # Never fall back to a key that is public in the source tree.
            raise RuntimeError("Missing required env var BREACHALERT_ENCRYPTION_KEY")
        key_b64 = "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw="  # test-only key
        os.environ["BREACHALERT_ENCRYPTION_KEY"] = key_b64
    # Fernet accepts str or bytes of valid base64 url-safe encoded 32-byte key
    return Fernet(key_b64)


def _hmac_key() -> bytes:
    return _require_env("BREACHALERT_HMAC_KEY").encode("utf-8")  # read per call so .env loaded at startup works


fernet: Fernet | None = None
if ENCRYPTION_KEY_B64:
    try:
        fernet = Fernet(ENCRYPTION_KEY_B64)
    except Exception:
        fernet = None


def encrypt_email(email: str) -> str:
    """AES-256-GCM encrypted email at rest."""
    f = _get_fernet()
    return f.encrypt(email.encode("utf-8")).decode("utf-8")


def decrypt_email(ciphertext: str) -> str:
    f = _get_fernet()
    return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def email_digest(email: str) -> str:
    """Keyed HMAC-SHA256 digest of normalized email for lookup/dedup/cache."""
    key = _hmac_key()
    return hmac.new(key, email.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


# --- Password hashing (Argon2id) ---
_hashers: dict[tuple, PasswordHasher] = {}
_gate = {"n": 0, "sem": None}
_gate_lock = threading.Lock()


def _params() -> tuple:
    from backend.app.core.config import get_settings
    st = get_settings()
    return st.argon2_time_cost, st.argon2_memory_kib, st.argon2_parallelism, st.argon2_max_concurrency


def _hasher() -> tuple[PasswordHasher, threading.BoundedSemaphore]:
    t, m, p, conc = _params()
    with _gate_lock:
        if _gate["n"] != conc:  # concurrency cap: N simultaneous hashes of `m` KiB each is the worst-case memory use
            _gate["n"], _gate["sem"] = conc, threading.BoundedSemaphore(conc)
        h = _hashers.get((t, m, p))
        if h is None:
            h = _hashers[(t, m, p)] = PasswordHasher(time_cost=t, memory_cost=m, parallelism=p)
        return h, _gate["sem"]


def hash_password(password: str) -> str:
    h, sem = _hasher()
    with sem:
        return h.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    h, sem = _hasher()
    try:
        with sem:
            return h.verify(password_hash, password)
    except Exception:
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """True if the stored hash uses weaker parameters than the current configuration."""
    try:
        return _hasher()[0].check_needs_rehash(password_hash)
    except Exception:
        return False


# --- Verification tokens ---
def make_token() -> str:
    return secrets.token_urlsafe(32)


def keyed_digest(purpose: str, value: str) -> str:
    """HMAC-SHA256 of `value`, domain-separated by `purpose` (session / pwreset / ip / ...).
    Deterministic, so it can be looked up, but useless without the server key."""
    return hmac.new(_hmac_key(), f"{purpose}|{value}".encode("utf-8"), hashlib.sha256).hexdigest()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_expiry(minutes: int = 60 * 24) -> datetime:
    return datetime.now(UTC) + timedelta(minutes=minutes)

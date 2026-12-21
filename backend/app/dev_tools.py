"""Local development helpers.

  python -m backend.app.dev_tools setup   # add missing keys + SQLite URL to .env (never overwrites)
  python -m backend.app.dev_tools seed    # demo Family user, 2 verified watches, simulated exposures
  python -m backend.app.dev_tools argon2-bench   # time Argon2id settings on THIS machine and suggest values
  python -m backend.app.dev_tools mail-check you@your-domain.example   # send ONE real test email with the configured provider

The demo data is simulated: it comes from fixtures/provider_responses.json via the mock provider.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

ENV = Path(".env")
DEMO_EMAIL, DEMO_PASSWORD = "demo@example.test", "demo-password-123"


def setup() -> None:
    from cryptography.fernet import Fernet

    existing = ENV.read_text(encoding="utf-8") if ENV.exists() else ""
    have = {l.split("=", 1)[0] for l in existing.splitlines() if "=" in l and not l.startswith("#")}
    add = {
        "BREACHALERT_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "BREACHALERT_HMAC_KEY": secrets.token_hex(32),
        "BREACHALERT_DATABASE_URL": "sqlite:///./breachalert-dev.db",
    }
    lines = [f"{k}={v}" for k, v in add.items() if k not in have]
    if lines:
        ENV.write_text(existing.rstrip("\n") + ("\n" if existing else "") + "\n".join(lines) + "\n", encoding="utf-8")
    print("added to .env:", ", ".join(l.split("=")[0] for l in lines) or "nothing (already set)")


def seed() -> None:
    from backend.app.core.env import load_env

    load_env()
    from datetime import datetime, timezone

    from sqlalchemy import select

    from backend.app.core.security import email_digest, encrypt_email
    from backend.app.db.models import Plan, User, WatchedEmail, WatchStatus
    from backend.app.db.session import create_all, get_session_factory
    from backend.app.providers.base import LookupRequest
    from backend.app.providers.mock import MockProvider
    from backend.app.services.auth import register
    from backend.app.services.scan_results import record_result

    create_all()
    with get_session_factory()() as db:
        user = db.scalar(select(User).where(User.email_digest == email_digest(DEMO_EMAIL)))
        if user is None:
            user = register(db, DEMO_EMAIL, DEMO_PASSWORD, plan="family").user
        if user.email_verified_at is None:  # the demo account is simulated: no mailbox to confirm
            user.email_verified_at = datetime.now(timezone.utc)
            db.commit()
        now = datetime.now(timezone.utc)
        provider = MockProvider.from_fixture()
        for wid, email in (("a1", "alex@example.test"), ("a2", "sam@example.test")):  # ids match the fixture
            if db.get(WatchedEmail, wid) is None:
                db.add(WatchedEmail(id=wid, user_id=user.id, email_encrypted=encrypt_email(email),
                                    email_digest=email_digest(email), verified_at=now, status=WatchStatus.ACTIVE))
                db.commit()
                record_result(db, wid, provider.lookup(LookupRequest(wid, email)), now)
    print(f"demo user: {DEMO_EMAIL} / {DEMO_PASSWORD}  (simulated data; plan: family)")


def argon2_bench() -> None:
    """Benchmark candidate Argon2id settings (target roughly 100-300 ms per hash on the production host)."""
    import time

    from argon2 import PasswordHasher

    print("time_cost memory_MiB parallelism  ms/hash")
    best = None
    for t, m, p in ((2, 19456, 1), (3, 65536, 2), (4, 65536, 2), (3, 65536, 4), (4, 131072, 2), (6, 65536, 2), (6, 131072, 4)):
        h = PasswordHasher(time_cost=t, memory_cost=m, parallelism=p)
        h.hash("warm-up")
        t0 = time.perf_counter()
        for _ in range(5):
            h.hash("benchmark-password")
        ms = (time.perf_counter() - t0) / 5 * 1000
        print(f"{t:>9} {m // 1024:>10} {p:>11} {ms:>8.0f}")
        if 100 <= ms <= 300 and (best is None or m > best[1]):
            best = (t, m, p)
    print("suggested: BREACHALERT_ARGON2_TIME_COST=%d BREACHALERT_ARGON2_MEMORY_KIB=%d BREACHALERT_ARGON2_PARALLELISM=%d" % best
          if best else "no candidate fell in 100-300 ms: pick the slowest acceptable row (never below 2 / 19456 / 1)")


def mail_check() -> None:
    """Operator check for the real email provider (Brevo). Sends a single plain test message to the address given
    and prints only the outcome. The API key and the address are never printed or logged. With the mock provider it
    refuses, because a mock cannot prove delivery."""
    from backend.app.core.config import get_settings
    from backend.app.core.env import load_env

    load_env()
    get_settings.cache_clear()
    s = get_settings()
    to = sys.argv[2] if len(sys.argv) > 2 else ""
    if "@" not in to:
        sys.exit("usage: python -m backend.app.dev_tools mail-check you@your-domain.example")
    if s.email_provider == "mock":
        sys.exit("BREACHALERT_EMAIL_PROVIDER is 'mock': nothing was sent. Set it to 'brevo' with BREACHALERT_BREVO_API_KEY "
                 "and a BREACHALERT_EMAIL_FROM that is a validated sender or authenticated domain in Brevo.")
    from backend.app.notifications.base import Message
    from backend.app.notifications.senders import build_senders

    r = build_senders(s)["email"].send(Message("email", to, "This is a BreachAlert delivery check. No action is needed.",
                                               "mail-check", "BreachAlert delivery check"))
    if r.ok:
        print(f"accepted by {s.email_provider} (HTTP 2xx). Now confirm it arrived in the inbox, and check spam: acceptance is not delivery.")
    else:
        sys.exit(f"NOT accepted: {r.error} (retryable={r.retryable})")


if __name__ == "__main__":
    {"setup": setup, "seed": seed, "mail-check": mail_check, "argon2-bench": argon2_bench}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()

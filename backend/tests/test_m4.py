"""Milestone 4 backend tests: DB models, session, services, auth, verification, deletion."""

from __future__ import annotations

import os
import pytest
from datetime import UTC, datetime
from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Set test DATABASE_URL before importing models/services
os.environ["BREACHALERT_DATABASE_URL"] = "sqlite:///:memory:"
# Valid Fernet key (base64 of 32 bytes)
os.environ["BREACHALERT_ENCRYPTION_KEY"] = "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw="
os.environ["BREACHALERT_HMAC_KEY"] = "test_hmac_key_32_chars_minimum!"

from backend.app.db.base import Base
from backend.app.db.models import (
    User,
    WatchedEmail,
    VerificationToken,
    Breach,
    Exposure,
    Scan,
    Notification,
    Plan,
    ScanStatus,
    NotificationStatus,
    WatchStatus,
)
from backend.app.db.session import get_engine, get_session_factory, create_all, drop_all
from backend.app.services.auth import register, login
from backend.app.services.watches import WatchService, VerificationService
from backend.app.services.deletion import delete_watch, delete_account
from backend.app.core.security import (
    hash_password,
    verify_password,
    encrypt_email,
    decrypt_email,
    email_digest,
    hash_token,
    token_expiry,
)


@pytest.fixture(scope="function")
def engine():
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(eng)
    yield eng
    Base.metadata.drop_all(eng)


@pytest.fixture(scope="function")
def db(engine) -> Generator[Session, None, None]:
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = factory()
    try:
        yield session
    finally:
        session.close()


class TestSecurityPrimitives:
    def test_password_hash_verify(self):
        pw = "correct-horse-battery-staple-123"
        h = hash_password(pw)
        assert verify_password(pw, h)
        assert not verify_password("wrong", h)

    def test_encrypt_decrypt_email(self):
        e = "alex@example.test"
        ct = encrypt_email(e)
        pt = decrypt_email(ct)
        assert pt == e
        assert ct != e

    def test_email_digest_deterministic(self):
        e = "Alex@Example.Test"
        d1 = email_digest(e)
        d2 = email_digest(e.lower())
        assert d1 == d2
        assert len(d1) == 64

    def test_token_hash_and_expiry(self):
        t = "my-verification-token"
        h = hash_token(t)
        assert len(h) == 64
        exp = token_expiry(60)
        assert exp > datetime.now(UTC)


class TestModels:
    def test_user_creation(self, db):
        u = User(
            id="u1",
            email_encrypted=encrypt_email("test@example.test"),
            email_digest=email_digest("test@example.test"),
            password_hash=hash_password("password123"),
            plan=Plan.FREE,
        )
        db.add(u)
        db.commit()
        assert u.id == "u1"
        assert u.plan == Plan.FREE

    def test_watch_creation_with_encryption(self, db):
        u = User(
            id="u1",
            email_encrypted=encrypt_email("user@example.test"),
            email_digest=email_digest("user@example.test"),
            password_hash=hash_password("password123"),
        )
        db.add(u)
        db.commit()

        w = WatchedEmail(
            id="wat_1",
            user_id="u1",
            email_encrypted=encrypt_email("alex@example.test"),
            email_digest=email_digest("alex@example.test"),
            verified_at=None,
            status=WatchStatus.PENDING,
            scan_status=ScanStatus.QUEUED,
        )
        db.add(w)
        db.commit()
        assert w.user_id == "u1"
        assert w.status == WatchStatus.PENDING

    def test_exposure_unique_constraint(self, db):
        b = Breach(id="b1", name="TestBreach", breach_date=datetime.now(UTC), added_date=datetime.now(UTC))
        db.add(b)
        db.commit()

        w = WatchedEmail(
            id="wat_1",
            user_id="u1",
            email_encrypted=encrypt_email("alex@example.test"),
            email_digest=email_digest("alex@example.test"),
            status=WatchStatus.ACTIVE,
        )
        db.add(w)
        db.commit()

        e1 = Exposure(id="exp_1", watch_id="wat_1", breach_id="b1", breach_name="TestBreach", first_seen_at=datetime.now(UTC))
        db.add(e1)
        db.commit()

        e2 = Exposure(id="exp_2", watch_id="wat_1", breach_id="b1", breach_name="TestBreach", first_seen_at=datetime.now(UTC))
        db.add(e2)
        with pytest.raises(Exception):
            db.commit()

    def test_notification_idempotency(self, db):
        w = WatchedEmail(
            id="wat_1",
            user_id="u1",
            email_encrypted=encrypt_email("alex@example.test"),
            email_digest=email_digest("alex@example.test"),
            status=WatchStatus.ACTIVE,
        )
        db.add(w)
        db.commit()

        n1 = Notification(
            id="not_1",
            watch_id="wat_1",
            breach_name="TestBreach",
            channel="email",
            idempotency_key="wat_1:TestBreach",
            status=NotificationStatus.PENDING,
        )
        db.add(n1)
        db.commit()

        n2 = Notification(
            id="not_2",
            watch_id="wat_1",
            breach_name="TestBreach",
            channel="sms",
            idempotency_key="wat_1:TestBreach",
            status=NotificationStatus.PENDING,
        )
        db.add(n2)
        with pytest.raises(Exception):
            db.commit()


class TestAuthService:
    def test_register_and_login(self, db):
        res = register(db, "newuser@example.test", "secure-password-123", "free")
        assert res.success
        assert res.user is not None
        assert res.user.email_digest == email_digest("newuser@example.test")

        # Duplicate email should fail
        res2 = register(db, "newuser@example.test", "another-pass-456", "free")
        assert not res2.success

        # Login with correct password
        login_res = login(db, "newuser@example.test", "secure-password-123")
        assert login_res.success
        assert login_res.user is not None

        # Login with wrong password
        login_res2 = login(db, "newuser@example.test", "wrong")
        assert not login_res2.success


class TestWatchService:
    def test_create_watch(self, db):
        # First create user
        res = register(db, "owner@example.test", "password123")
        assert res.success
        user_id = res.user.id

        svc = WatchService(db)
        watch_id, success = svc.create_watch("alex@example.test", user_id)
        assert success
        assert watch_id is not None
        assert watch_id.startswith("wat_")

    def test_list_watches(self, db):
        res = register(db, "owner2@example.test", "password123", plan="family")
        user_id = res.user.id
        svc = WatchService(db)

        svc.create_watch("alex@example.test", user_id)
        svc.create_watch("sam@example.test", user_id)

        watches = svc.list_watches(user_id)
        assert len(watches) == 2

    def test_delete_watch_cascades(self, db):
        res = register(db, "owner3@example.test", "password123")
        user_id = res.user.id
        svc = WatchService(db)

        watch_id, _ = svc.create_watch("alex@example.test", user_id)

        # Add a scan and notification
        from backend.app.db.models import Scan, Notification
        scan = Scan(id=1, watch_id=watch_id, requested_at=datetime.now(UTC), status=ScanStatus.COMPLETED)
        db.add(scan)
        notif = Notification(id="not_1", watch_id=watch_id, breach_name="B1", channel="email", idempotency_key=f"{watch_id}:B1", status=NotificationStatus.PENDING)
        db.add(notif)
        db.commit()

        # Delete watch
        deleted = delete_watch(db, watch_id, user_id)
        assert deleted

        # Verify cascade
        scans = db.query(Scan).filter(Scan.watch_id == watch_id).all()
        notifs = db.query(Notification).filter(Notification.watch_id == watch_id).all()
        assert len(scans) == 0
        assert len(notifs) == 0


class TestVerificationService:
    def test_create_and_validate_token(self, db):
        res = register(db, "verify_user@example.test", "password123")
        user_id = res.user.id
        svc = WatchService(db)
        watch_id, _ = svc.create_watch("alex@example.test", user_id)

        vs = VerificationService(db)
        token = vs.create_token(watch_id, user_id)
        assert token is not None

        # Validate token
        valid = vs.validate_token(watch_id, token)
        assert valid

        # Re-use same token should fail
        valid2 = vs.validate_token(watch_id, token)
        assert not valid2


class TestDeletionService:
    def test_delete_account(self, db):
        res = register(db, "delete_me@example.test", "password123")
        user_id = res.user.id
        svc = WatchService(db)
        svc.create_watch("alex@example.test", user_id)

        deleted = delete_account(db, user_id)
        assert deleted

        user = db.query(User).filter(User.id == user_id).first()
        assert user is None

    def test_purge_user_data(self, db):
        res = register(db, "purge_me@example.test", "password123")
        user_id = res.user.id
        svc = WatchService(db)
        svc.create_watch("alex@example.test", user_id)

        from backend.app.services.deletion import purge_user_data
        counts = purge_user_data(db, user_id)
        assert counts["watches"] == 1

        # Account still exists
        user = db.query(User).filter(User.id == user_id).first()
        assert user is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

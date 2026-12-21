"""Request dependencies: DB session, authenticated user, CSRF check, cookies."""

from __future__ import annotations

from typing import Iterator

from fastapi import Depends, Request, Response
from sqlalchemy.orm import Session

from backend.app.core import session as sess, throttle
from backend.app.core.config import get_settings
from backend.app.core.errors import ApiProblem, auth_required, forbidden
from backend.app.db.models import User
from backend.app.db.session import get_session_factory
from backend.app.services import sessions

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def get_db() -> Iterator[Session]:
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    settings = get_settings()
    session = sessions.validate(db, request.cookies.get(sess.session_cookie_name(settings.secure_cookies)))
    user = db.get(User, session.user_id) if session else None
    if user is None:
        raise auth_required()
    request.state.session_id = session.id
    if request.method in UNSAFE:  # double-submit CSRF token
        import hmac

        cookie, header = request.cookies.get(sess.CSRF_COOKIE, ""), request.headers.get(sess.CSRF_HEADER, "")
        if not cookie or not hmac.compare_digest(cookie, header):
            raise forbidden("CSRF token missing or invalid")
    return user


def set_session_cookies(response: Response, token: str) -> None:
    s = get_settings()
    secure = s.secure_cookies
    # HttpOnly session cookie; SameSite=Lax (Strict would drop it on links from emails);
    # max-age equals the server-side absolute lifetime.
    response.set_cookie(sess.session_cookie_name(secure), token, max_age=s.session_ttl_seconds,
                        httponly=True, secure=secure, samesite="lax", path="/")
    # Readable by the frontend so it can echo it in X-CSRF-Token (rotated on every login).
    response.set_cookie(sess.CSRF_COOKIE, sess.new_csrf(), max_age=s.session_ttl_seconds,
                        httponly=False, secure=secure, samesite="lax", path="/")


def clear_session_cookies(response: Response) -> None:
    secure = get_settings().secure_cookies
    response.delete_cookie(sess.session_cookie_name(secure), path="/", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie(sess.CSRF_COOKIE, path="/", secure=secure, samesite="lax")


def client_ip(request: Request) -> str:
    """Client address for throttling. X-Forwarded-For is trusted only for the configured number
    of proxy hops (the proxy appends the real peer last), so clients cannot spoof it by default."""
    hops = get_settings().trusted_proxy_hops
    xff = request.headers.get("x-forwarded-for")
    if hops > 0 and xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.client.host if request.client else "unknown"


def problem(status: int, title: str, detail: str, kind: str) -> ApiProblem:
    return ApiProblem(status, title, detail, kind)


def _auth_redis(request: Request, *, required: bool):
    """Redis client for throttling and the breached-password cache. Short timeouts: a hung Redis must not hang sign-in."""
    client = getattr(request.app.state, "auth_redis", None)
    if client is None:
        url = get_settings().redis_url
        if not url:
            if required:
                raise ApiProblem(503, "Service Unavailable", "Sign-in is temporarily unavailable", "service-unavailable")
            return None
        from backend.app.jobs.redis_client import get_redis
        client = request.app.state.auth_redis = get_redis(url, socket_timeout=1.0, connect_timeout=1.0, retries=0)
    return client


def get_limiter(request: Request, db: Session = Depends(get_db)) -> throttle.Limiter:
    """Redis-backed limiter (atomic) unless the database store is explicitly selected."""
    s = get_settings()
    if s.throttle_backend == "database":
        return throttle.Limiter(db)
    client = _auth_redis(request, required=True)
    return throttle.Limiter(db, client)


def get_password_screen(request: Request):
    from backend.app.services.password_screen import PasswordScreen

    screen = getattr(request.app.state, "password_screen", None)
    if screen is None:
        s = get_settings()
        client = None
        if s.pwned_passwords_enabled:
            from backend.app.providers.pwned_passwords import PwnedPasswordsClient
            client = PwnedPasswordsClient(base_url=s.pwned_passwords_base_url, user_agent=s.hibp_user_agent,
                                          timeout_seconds=s.pwned_passwords_timeout_seconds)
        screen = request.app.state.password_screen = PasswordScreen(
            client, _auth_redis(request, required=False), ttl_seconds=s.pwned_passwords_cache_ttl_seconds)
    return screen

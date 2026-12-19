"""Request dependencies: DB session, authenticated user, CSRF check, cookies."""

from __future__ import annotations

from typing import Iterator

from fastapi import Depends, Request, Response
from sqlalchemy.orm import Session

from backend.app.core import session as sess
from backend.app.core.config import get_settings
from backend.app.core.errors import ApiProblem, auth_required, forbidden
from backend.app.db.models import User
from backend.app.db.session import get_session_factory

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def get_db() -> Iterator[Session]:
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user_id = sess.verify(request.cookies.get(sess.SESSION_COOKIE))
    user = db.get(User, user_id) if user_id else None
    if user is None:
        raise auth_required()
    if request.method in UNSAFE:  # double-submit CSRF token
        import hmac

        cookie, header = request.cookies.get(sess.CSRF_COOKIE, ""), request.headers.get(sess.CSRF_HEADER, "")
        if not cookie or not hmac.compare_digest(cookie, header):
            raise forbidden("CSRF token missing or invalid")
    return user


def set_session_cookies(response: Response, user_id: str) -> None:
    secure = get_settings().is_production
    response.set_cookie(sess.SESSION_COOKIE, sess.issue(user_id), max_age=sess.SESSION_TTL_SECONDS,
                        httponly=True, secure=secure, samesite="lax", path="/")
    # Readable by the frontend so it can echo it in X-CSRF-Token.
    response.set_cookie(sess.CSRF_COOKIE, sess.new_csrf(), max_age=sess.SESSION_TTL_SECONDS,
                        httponly=False, secure=secure, samesite="lax", path="/")


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(sess.SESSION_COOKIE, path="/")
    response.delete_cookie(sess.CSRF_COOKIE, path="/")


def problem(status: int, title: str, detail: str, kind: str) -> ApiProblem:
    return ApiProblem(status, title, detail, kind)

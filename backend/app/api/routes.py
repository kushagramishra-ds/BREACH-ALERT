"""Versioned /api/v1 routes backed by the database (replaces the M3 mock service).

Every resource query is scoped to the authenticated user; other users' ids return 404.
Mutating requests need the session cookie plus a matching X-CSRF-Token header.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.api.deps import clear_session_cookies, client_ip, current_user, get_db, get_limiter, get_password_screen, set_session_cookies
from backend.app.core.config import get_settings
from backend.app.core.errors import ApiProblem, forbidden, not_found, service_unavailable
from backend.app.core import password_rules, throttle
from backend.app.core.password_rules import WeakPassword
from backend.app.core.security import decrypt_email, email_digest, hash_password, keyed_digest, verify_password
from backend.app.db.models import (
    AuditEvent, Breach, Exposure, Notification, NotificationStatus, Plan, Scan, ScanStatus, User, WatchedEmail, WatchStatus,
)
from backend.app.notifications import auth_mail
from backend.app.notifications.base import Message
from backend.app.notifications.templates import ATTRIBUTION
from backend.app.providers.disclosure import HIBP_ATTRIBUTION, HIBP_EMAIL_SHARING_DISCLOSURE
from backend.app.schemas.app import (
    Attribution, ClassCount, ConsentResponse, ConsentUpdate, DashboardSummary, MonthCount, ResendResponse,
)
from backend.app.schemas.auth import (
    EmailRequest, EmailVerifyConfirm, LoginRequest, PasswordChange, PasswordResetConfirm, PasswordResetRequest, PasswordResetRequested,
    RegisterAccepted, RegisterRequest, RegisterResponse, UserResponse,
)
from backend.app.schemas.exposures import ExposureListResponse, ExposureResponse
from backend.app.schemas.notifications import NotificationListResponse, NotificationResponse
from backend.app.schemas.plan import (AccountResponse, PhoneRequest, PhoneStarted, PhoneVerifyRequest, PlanResponse,
                                      PlanSwitchRequest, entitlements_for)
from backend.app.schemas.watches import (
    ScanListResponse, ScanResponse, ScanTriggerResponse, VerifyRequest, VerifyResponse, WatchCreate,
    WatchListResponse, WatchResponse, mask_email,
)
from backend.app.services import audit, email_verification, password_reset, phone as phone_svc, sessions
from backend.app.services.auth import login as svc_login, register as svc_register
from backend.app.services.deletion import delete_account as svc_delete_account
from backend.app.services.recommendations import recommend_text
from backend.app.services.watches import VerificationService, WatchService

log = logging.getLogger("breachalert.api")
router = APIRouter()
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)


def _plan(u: User) -> str:
    return getattr(u.plan, "value", u.plan)


def _user_dto(u: User) -> UserResponse:
    return UserResponse(id=u.id, email=decrypt_email(u.email_encrypted), plan=_plan(u), created_at=_aware(u.created_at))


def _owned_watch(db: Session, user: User, watch_id: str) -> WatchedEmail:
    w = db.scalar(select(WatchedEmail).where(WatchedEmail.id == watch_id, WatchedEmail.user_id == user.id))
    if w is None:
        raise not_found("Watch not found")
    return w


def _watch_dto(w: WatchedEmail, has_scans: bool, mask: bool) -> WatchResponse:
    email = decrypt_email(w.email_encrypted)
    status = w.scan_status.value if (has_scans or w.last_scan_at) else "never"
    return WatchResponse(
        id=w.id, email=mask_email(email) if mask else email, verified=w.verified_at is not None,
        verified_at=_aware(w.verified_at), created_at=_aware(w.created_at), last_scan_at=_aware(w.last_scan_at),
        scan_status=status,
    )


def _scanned_ids(db: Session, ids: list[str]) -> set[str]:
    return set(db.scalars(select(Scan.watch_id).where(Scan.watch_id.in_(ids)).distinct())) if ids else set()


def _date(d: datetime | None):
    return d.date() if d else None


def _exposure_dto(db: Session, e: Exposure, watch: WatchedEmail, breach: Breach, mask: bool) -> ExposureResponse:
    email = decrypt_email(watch.email_encrypted)
    classes = list(breach.data_classes or [])
    return ExposureResponse(
        id=e.id, watch_id=watch.id, watch_email=mask_email(email) if mask else email, breach_name=e.breach_name,
        breach_date=_date(breach.breach_date), added_date=_date(breach.added_date), data_classes=classes,
        first_seen_at=_aware(e.first_seen_at), last_scan_at=_aware(watch.last_scan_at or e.last_seen_at),
        recommendations=recommend_text(classes), provider=breach.provider, provider_url=breach.provider_url,
        simulated=breach.provider == "mock",
    )


def _exposure_rows(db: Session, user: User, watch_id: str | None = None):
    q = (select(Exposure, WatchedEmail, Breach)
         .join(WatchedEmail, WatchedEmail.id == Exposure.watch_id)
         .join(Breach, Breach.id == Exposure.breach_id)
         .where(WatchedEmail.user_id == user.id).order_by(Exposure.first_seen_at.desc()))
    if watch_id:
        q = q.where(Exposure.watch_id == watch_id)
    return db.execute(q).all()


# ------------------------------------------------------------------ health
@router.get("/health", tags=["health"])
def api_health() -> JSONResponse:
    return JSONResponse({"status": "ok"})


# ------------------------------------------------------------------ auth
def _start_session(db: Session, response: Response, user: User) -> None:
    set_session_cookies(response, sessions.create_session(db, user.id))


def _locked(wait: int) -> ApiProblem:
    return ApiProblem(429, "Too Many Requests", f"Too many attempts. Try again in {max(1, -(-wait // 60))} minute(s).",
                      "rate-limited", headers={"Retry-After": str(wait)})


def _audit(db: Session, request: Request, event: str, outcome: str, *, email: str | None = None,
           user: User | None = None, detail: str | None = None) -> None:
    audit.record(db, event, outcome, ip=client_ip(request), email=email, user_id=user.id if user else None, detail=detail)


def _check_locks(db: Session, request: Request, lim: throttle.Limiter, *keys: str, email: str | None = None) -> None:
    wait = lim.locked_for(*keys)
    if wait:
        _audit(db, request, "rate_limited", "blocked", email=email)
        raise _locked(wait)


def _reject_compromised(screen, password: str) -> None:
    """Breached passwords are refused (the answer depends only on the password, so it reveals nothing about accounts).
    An unavailable checker fails open."""
    if screen.is_compromised(password):
        raise ApiProblem(422, "Validation Error",
                         "This password has appeared in known data breaches. Please choose a different one.", "password-compromised")


def _weak(exc) -> ApiProblem:
    return ApiProblem(422, "Validation Error", "The password must not contain your email address. Please choose a different one.",
                      "password-too-similar")


def _pair(email: str, ip: str) -> str:
    return keyed_digest("pair", f"{email.strip().lower()}|{ip}")


def _mail_gate(db: Session, request: Request, lim: throttle.Limiter, kind: str, email: str) -> bool:
    """Throttle endpoints that send mail. The caller's own IP / (address, IP) pair get a visible 429; the per-address
    ceiling never does (it silently skips the mail), so a stranger cannot stop the owner requesting help or learn anything."""
    ip, e = client_ip(request), email.strip().lower()
    ip_key, pair_key, acct_key = (f"{kind}:ip:{keyed_digest('ip', ip)}", f"{kind}:pair:{_pair(e, ip)}",
                                  f"{kind}:acct:{keyed_digest('acct', e)}")
    _check_locks(db, request, lim, ip_key, pair_key, email=e)
    lim.fail(ip_key, throttle.REGISTER_IP if kind == "register" else throttle.RESET_REQUEST_IP)
    lim.fail(pair_key, throttle.RESET_REQUEST_ACCOUNT)
    send = lim.locked_for(acct_key) == 0
    lim.fail(acct_key, throttle.MAIL_ACCOUNT)
    return send


def _queue_mail(request: Request, tasks: BackgroundTasks, user: User, subject: str, body: str, key: str) -> None:
    kind = key.split(":", 1)[0]  # message kind only: the key also carries ids that must not reach logs
    tasks.add_task(auth_mail.deliver, _senders(request)["email"],
                   Message("email", decrypt_email(user.email_encrypted), body, key, subject), kind)


def _verification_mail(request: Request, tasks: BackgroundTasks, db: Session, user: User) -> str:
    s = get_settings()
    token = email_verification.issue(db, user)
    link = f"{s.frontend_url.rstrip('/')}/verify-email?token={token}"
    _queue_mail(request, tasks, user, "Confirm your BreachAlert account",
                f"Confirm this address to finish creating your BreachAlert account. The link works once and expires in "
                f"{s.email_verification_ttl_hours} hours:\n{link}\n\nIf you did not sign up, ignore this message.",
                f"verify-account:{secrets.token_hex(6)}")
    return token


def _dev_token(token: str | None) -> str | None:
    s = get_settings()
    return token if token and not s.is_production and s.email_provider == "mock" else None


@router.post("/auth/register", status_code=202, response_model=RegisterAccepted, tags=["auth"])
def register(payload: RegisterRequest, request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db),
             lim: throttle.Limiter = Depends(get_limiter), screen=Depends(get_password_screen)) -> RegisterAccepted:
    """Same answer whether or not the address is already registered; the owner is told by email."""
    email = payload.email.strip()
    if not _EMAIL.match(email):
        raise ApiProblem(422, "Validation Error", "Invalid email format", "validation-error")
    try:
        password_rules.check(payload.password, email)
    except WeakPassword as exc:
        raise _weak(exc)
    _reject_compromised(screen, payload.password)  # before the mail gate: a rejected typo must not use up the quota
    send = _mail_gate(db, request, lim, "register", email)
    try:
        res = svc_register(db, email, payload.password)
    except IntegrityError:  # concurrent signup for the same address
        db.rollback()
        res = svc_register(db, email, payload.password)
    if not res.success and res.user is None:
        raise ApiProblem(422, "Validation Error", "Invalid registration details", "validation-error")
    user, token = res.user, None
    if res.success or user.email_verified_at is None:
        if send:
            token = _verification_mail(request, tasks, db, user)
        _audit(db, request, "register_requested", "success", email=email, user=user, detail="new" if res.success else "unverified")
    else:
        if send:
            _queue_mail(request, tasks, user, "You already have a BreachAlert account",
                        f"Someone tried to create a BreachAlert account with this address, but you already have one. "
                        f"Sign in, or reset your password at {get_settings().frontend_url.rstrip('/')}/forgot-password "
                        "if you have forgotten it. If this was not you, no action is needed.",
                        f"register-existing:{secrets.token_hex(6)}")
        _audit(db, request, "register_existing_account", "success", email=email, user=user)
    return RegisterAccepted(dev_verification_token=_dev_token(token))


@router.post("/auth/verify-email", status_code=204, tags=["auth"])
def verify_email(payload: EmailVerifyConfirm, request: Request, db: Session = Depends(get_db),
                 lim: throttle.Limiter = Depends(get_limiter), screen=Depends(get_password_screen)) -> Response:
    ip = f"verify:ip:{keyed_digest('ip', client_ip(request))}"
    _check_locks(db, request, lim, ip)
    _reject_compromised(screen, payload.password)  # before the token is consumed, so the link survives a retry
    try:
        user = email_verification.confirm(db, payload.token, payload.password)
    except WeakPassword as exc:
        raise _weak(exc)
    if user is None:
        lim.fail(ip, throttle.RESET_CONFIRM_IP)
        _audit(db, request, "email_verify_failed", "failure")
        raise ApiProblem(400, "Bad Request", "This confirmation link is invalid or has expired", "invalid-token")
    _audit(db, request, "email_verified", "success", user=user)
    return Response(status_code=204)


@router.post("/auth/verify-email/resend", status_code=202, response_model=RegisterAccepted, tags=["auth"])
def resend_account_verification(payload: EmailRequest, request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db),
                                lim: throttle.Limiter = Depends(get_limiter)) -> RegisterAccepted:
    email = payload.email.strip().lower()
    send = _mail_gate(db, request, lim, "verify-resend", email)
    user = db.scalar(select(User).where(User.email_digest == email_digest(email)))
    token = None
    if user is not None and user.email_verified_at is None and send:
        token = _verification_mail(request, tasks, db, user)
    return RegisterAccepted(dev_verification_token=_dev_token(token))


@router.post("/auth/login", response_model=RegisterResponse, tags=["auth"])
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db),
          lim: throttle.Limiter = Depends(get_limiter)) -> RegisterResponse:
    email, ipaddr = payload.email.strip().lower(), client_ip(request)
    # Per (account, IP) pair so a stranger cannot lock the owner out from elsewhere; a high per-account ceiling
    # and a per-IP ceiling still stop distributed and spraying attacks.
    pair = f"login:pair:{_pair(email, ipaddr)}"
    acct = f"login:acct:{keyed_digest('acct', email)}"
    ip = f"login:ip:{keyed_digest('ip', ipaddr)}"
    _check_locks(db, request, lim, pair, acct, ip, email=email)  # before any password check
    res = svc_login(db, payload.email.strip(), payload.password)
    if not res.success:  # same message for unknown user and wrong password
        locked = max(lim.fail(pair, throttle.LOGIN_ACCOUNT), lim.fail(acct, throttle.LOGIN_ACCOUNT_ANY_IP),
                     lim.fail(ip, throttle.LOGIN_IP))
        _audit(db, request, "login", "failure", email=email)
        if locked:
            _audit(db, request, "lockout", "blocked", email=email)
        raise ApiProblem(401, "Authentication Failed", "Invalid email or password", "credentials-invalid")
    lim.clear(pair)
    lim.clear(acct)
    if res.user.email_verified_at is None:
        _audit(db, request, "login_unverified", "blocked", email=email, user=res.user)
        raise ApiProblem(403, "Forbidden", "Confirm your email address first. Use the link we sent, or request a new one.",
                         "email-not-verified")
    _start_session(db, response, res.user)
    _audit(db, request, "login", "success", email=email, user=res.user)
    return RegisterResponse(user=_user_dto(res.user))


@router.post("/auth/logout", status_code=204, tags=["auth"])
def logout(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    sessions.revoke(db, request.state.session_id)  # the cookie is dead server-side immediately
    _audit(db, request, "logout", "success", user=user)
    resp = Response(status_code=204)
    clear_session_cookies(resp)
    return resp


@router.post("/auth/logout-all", status_code=204, tags=["auth"])
def logout_all(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    sessions.revoke_all(db, user.id)
    _audit(db, request, "logout_all", "success", user=user)
    resp = Response(status_code=204)
    clear_session_cookies(resp)
    return resp


@router.post("/auth/password", status_code=204, tags=["auth"])
def change_password(payload: PasswordChange, request: Request, user: User = Depends(current_user),
                    db: Session = Depends(get_db), lim: throttle.Limiter = Depends(get_limiter),
                    screen=Depends(get_password_screen)) -> Response:
    key = f"pwchange:acct:{keyed_digest('acct', user.id)}"
    _check_locks(db, request, lim, key)
    if not verify_password(payload.current_password, user.password_hash):
        lim.fail(key, throttle.LOGIN_ACCOUNT)
        _audit(db, request, "password_changed", "failure", user=user)
        raise ApiProblem(403, "Forbidden", "Current password is incorrect", "credentials-invalid")
    lim.clear(key)
    try:
        password_rules.check(payload.new_password, decrypt_email(user.email_encrypted))
    except WeakPassword as exc:
        raise _weak(exc)
    _reject_compromised(screen, payload.new_password)
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    sessions.revoke_all(db, user.id, except_id=request.state.session_id)  # other devices are signed out
    _audit(db, request, "password_changed", "success", user=user)
    return Response(status_code=204)


@router.post("/auth/password-reset/request", status_code=202, response_model=PasswordResetRequested, tags=["auth"])
def password_reset_request(payload: PasswordResetRequest, request: Request, tasks: BackgroundTasks,
                           db: Session = Depends(get_db), lim: throttle.Limiter = Depends(get_limiter)) -> PasswordResetRequested:
    """Always answers the same way, whether or not the account exists."""
    email = payload.email.strip().lower()
    send = _mail_gate(db, request, lim, "reset", email)
    created = password_reset.create_reset(db, email) if send else None
    _audit(db, request, "reset_requested", "success" if created else "blocked", email=email, user=created[0] if created else None)
    token = None
    if created:
        user, token = created
        s = get_settings()
        link = f"{s.frontend_url.rstrip('/')}/reset-password?token={token}"
        _queue_mail(request, tasks, user, "Reset your BreachAlert password",
                    f"Someone asked to reset your BreachAlert password. Use this link within "
                    f"{s.password_reset_ttl_minutes} minutes:\n{link}\n\nIf this was not you, ignore this message; "
                    "your password has not changed.", f"pwreset:{secrets.token_hex(6)}")
    return PasswordResetRequested(dev_reset_token=_dev_token(token))


@router.post("/auth/password-reset/confirm", status_code=204, tags=["auth"])
def password_reset_confirm(payload: PasswordResetConfirm, request: Request, tasks: BackgroundTasks,
                           db: Session = Depends(get_db), lim: throttle.Limiter = Depends(get_limiter),
                           screen=Depends(get_password_screen)) -> Response:
    ip = f"reset-confirm:ip:{keyed_digest('ip', client_ip(request))}"
    _check_locks(db, request, lim, ip)
    _reject_compromised(screen, payload.new_password)  # before the token is consumed
    try:
        user = password_reset.confirm_reset(db, payload.token, payload.new_password)
    except WeakPassword as exc:
        raise _weak(exc)
    if user is None:
        lim.fail(ip, throttle.RESET_CONFIRM_IP)
        _audit(db, request, "reset_failed", "failure")
        raise ApiProblem(400, "Bad Request", "This reset link is invalid or has expired", "invalid-token")
    if user.email_verified_at is None:  # the reset link went to the address: that proves control of it
        user.email_verified_at = datetime.now(UTC)
        db.commit()
    owner = decrypt_email(user.email_encrypted).lower()
    lim.clear(f"login:acct:{keyed_digest('acct', owner)}")   # the owner just proved who they are:
    lim.clear(f"login:pair:{_pair(owner, client_ip(request))}")  # lift locks from earlier typos on this device
    _audit(db, request, "reset_completed", "success", user=user)
    _queue_mail(request, tasks, user, "Your BreachAlert password was changed",
                "Your BreachAlert password was just changed and all sessions were signed out. If this was not you, reset it again and contact support.",
                f"pwchanged:{secrets.token_hex(6)}")
    return Response(status_code=204)


@router.get("/auth/me", response_model=UserResponse, tags=["auth"])
def me(user: User = Depends(current_user)) -> UserResponse:
    return _user_dto(user)


# ------------------------------------------------------------------ account / plan / consent
@router.get("/account", response_model=AccountResponse, tags=["account"])
def get_account(user: User = Depends(current_user), db: Session = Depends(get_db)) -> AccountResponse:
    count = db.scalar(select(func.count()).select_from(WatchedEmail).where(WatchedEmail.user_id == user.id))
    return AccountResponse(id=user.id, email=decrypt_email(user.email_encrypted), plan=_plan(user),
                           plan_entitlements=entitlements_for(_plan(user)), watch_count=count,
                           created_at=_aware(user.created_at),
                           phone_masked=phone_svc.mask(decrypt_email(user.phone_encrypted)) if user.phone_encrypted else None,
                           phone_verified=bool(user.phone_verified_at))


_PHONE_PROBLEMS = {
    "invalid-number": (422, "Enter the number in international format, e.g. +14155550123."),
    "too-soon": (429, "A code was sent a moment ago. Wait a minute before asking for another."),
    "no-pending-code": (422, "There is no code to confirm. Request a new one."),
    "wrong-code": (422, "That code is not correct."),
    "expired": (422, "That code has expired. Request a new one."),
}


def _phone_problem(code: str) -> ApiProblem:
    status, detail = _PHONE_PROBLEMS[code]
    return ApiProblem(status, "Validation Error" if status == 422 else "Too Many Requests", detail, f"phone-{code}",
                      headers={"Retry-After": "60"} if status == 429 else None)


@router.put("/account/phone", response_model=PhoneStarted, status_code=202, tags=["account"])
def set_phone(payload: PhoneRequest, request: Request, tasks: BackgroundTasks, user: User = Depends(current_user),
              db: Session = Depends(get_db)) -> PhoneStarted:
    """Family plan: register a number for SMS alerts. It receives nothing until the texted code is confirmed."""
    if not entitlements_for(_plan(user)).sms_enabled:
        raise forbidden("SMS alerts need the Family plan")
    since = datetime.now(UTC) - timedelta(hours=24)
    sent = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.user_id == user.id, AuditEvent.event == "phone_code_sent", AuditEvent.at > since))
    if (sent or 0) >= get_settings().sms_verification_per_day:   # SMS-pumping / cost guard, on top of the 60 s resend gap
        raise ApiProblem(429, "Too Many Requests", "Too many codes requested today. Try again tomorrow.", "phone-daily-limit",
                         headers={"Retry-After": "3600"})
    try:
        number, code = phone_svc.start(db, user, payload.phone)
    except phone_svc.PhoneError as exc:
        raise _phone_problem(exc.code) from None
    _audit(db, request, "phone_code_sent", "success", user=user)
    tasks.add_task(auth_mail.deliver, _senders(request)["sms"],
                   Message("sms", number, f"BreachAlert code: {code}. It expires in 10 minutes. Never share it.",
                           f"phone-code:{secrets.token_hex(6)}"), "phone-code")
    s = get_settings()
    echo = code if not s.is_production and s.sms_provider == "mock" else None
    return PhoneStarted(phone_masked=phone_svc.mask(number), dev_code=echo)


@router.post("/account/phone/verify", status_code=204, tags=["account"])
def verify_phone(payload: PhoneVerifyRequest, request: Request, user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> Response:
    try:
        phone_svc.confirm(db, user, payload.code)
    except phone_svc.PhoneError as exc:
        _audit(db, request, "phone_verify_failed", "failure", user=user, detail=exc.code)
        raise _phone_problem(exc.code) from None
    _audit(db, request, "phone_verified", "success", user=user)
    return Response(status_code=204)


@router.delete("/account/phone", status_code=204, tags=["account"])
def remove_phone(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    phone_svc.remove(db, user)
    _audit(db, request, "phone_removed", "success", user=user)
    return Response(status_code=204)


def _stop_billing_for_deletion(request: Request, db: Session, user: User) -> None:
    """Don't keep charging someone whose account is gone: ask the provider to end a real subscription (best effort)."""
    from backend.app.billing import service as billing
    from backend.app.api.billing import _provider

    sub = billing.get_subscription(db, user.id)
    if not (billing.has_active_subscription(sub) and sub.provider_subscription_id and sub.provider != "mock"):
        return
    try:
        _provider(request).cancel_at_period_end(sub.provider_subscription_id)
    except Exception as exc:  # noqa: BLE001
        log.error("could not cancel subscription of a deleted account at the provider (%s): cancel it manually", type(exc).__name__)


@router.delete("/account", status_code=204, tags=["account"])
def delete_account(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    _stop_billing_for_deletion(request, db, user)
    svc_delete_account(db, user.id)
    _audit(db, request, "account_deleted", "success")  # no user link: the person is gone
    resp = Response(status_code=204)
    clear_session_cookies(resp)
    return resp


@router.get("/plan", response_model=PlanResponse, tags=["plan"])
def get_plan(user: User = Depends(current_user)) -> PlanResponse:
    return PlanResponse(plan=_plan(user), plan_entitlements=entitlements_for(_plan(user)))


@router.post("/plan/switch", response_model=PlanResponse, tags=["plan"])
def switch_plan(payload: PlanSwitchRequest, user: User = Depends(current_user), db: Session = Depends(get_db)) -> PlanResponse:
    """Local-dev only: real billing arrives with Milestone 10."""
    if get_settings().is_production:
        raise forbidden("Plan switching is disabled in production")
    user.plan = Plan(payload.plan)
    db.commit()
    return PlanResponse(plan=payload.plan, plan_entitlements=entitlements_for(payload.plan))


def _consent_dto(user: User) -> ConsentResponse:
    return ConsentResponse(
        hibp_email_sharing=user.hibp_consent_at is not None, consented_at=_aware(user.hibp_consent_at),
        provider_mode=get_settings().provider_mode, disclosure=HIBP_EMAIL_SHARING_DISCLOSURE,
        attribution=Attribution(**HIBP_ATTRIBUTION),
    )


@router.get("/account/consent", response_model=ConsentResponse, tags=["account"])
def get_consent(user: User = Depends(current_user)) -> ConsentResponse:
    return _consent_dto(user)


@router.put("/account/consent", response_model=ConsentResponse, tags=["account"])
def put_consent(payload: ConsentUpdate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> ConsentResponse:
    if payload.hibp_email_sharing:
        if not payload.acknowledged_disclosure:
            raise ApiProblem(422, "Validation Error", "You must acknowledge the disclosure to opt in", "disclosure-not-acknowledged")
        user.hibp_consent_at = user.hibp_consent_at or datetime.now(UTC)
    else:
        user.hibp_consent_at = None
    db.commit()
    return _consent_dto(user)


# ------------------------------------------------------------------ watches
@router.get("/watches", response_model=WatchListResponse, tags=["watches"])
def list_watches(user: User = Depends(current_user), db: Session = Depends(get_db)) -> WatchListResponse:
    ws = WatchService(db).list_watches(user.id)
    scanned = _scanned_ids(db, [w.id for w in ws])
    return WatchListResponse(items=[_watch_dto(w, w.id in scanned, mask=True) for w in ws])


@router.post("/watches", status_code=201, response_model=WatchResponse, tags=["watches"])
def create_watch(payload: WatchCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> WatchResponse:
    email = payload.email.strip()
    if not _EMAIL.match(email):
        raise ApiProblem(422, "Validation Error", "Invalid email format", "validation-error")
    if db.scalar(select(WatchedEmail.id).where(WatchedEmail.user_id == user.id,
                                               WatchedEmail.email_digest == email_digest(email.lower()))):
        raise ApiProblem(409, "Conflict", "This address is already being watched", "conflict")
    count = db.scalar(select(func.count()).select_from(WatchedEmail).where(WatchedEmail.user_id == user.id))
    limit = entitlements_for(_plan(user)).max_watches
    if count >= limit:
        raise ApiProblem(403, "Plan Limit", f"Your plan allows {limit} watched address(es)", "plan-limit-exceeded")
    watch_id, ok = WatchService(db).create_watch(email, user.id)
    if not ok:
        raise ApiProblem(422, "Validation Error", "Could not create the watch", "validation-error")
    return _watch_dto(db.get(WatchedEmail, watch_id), False, mask=False)


@router.get("/watches/{watch_id}", response_model=WatchResponse, tags=["watches"])
def get_watch(watch_id: str = Path(...), user: User = Depends(current_user), db: Session = Depends(get_db)) -> WatchResponse:
    w = _owned_watch(db, user, watch_id)
    return _watch_dto(w, w.id in _scanned_ids(db, [w.id]), mask=False)


@router.delete("/watches/{watch_id}", status_code=204, tags=["watches"])
def delete_watch(watch_id: str = Path(...), user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    _owned_watch(db, user, watch_id)
    WatchService(db).delete_watch(watch_id, user.id)
    return Response(status_code=204)


def _senders(request: Request):
    if getattr(request.app.state, "senders", None) is None:
        from backend.app.notifications.senders import build_senders

        request.app.state.senders = build_senders(get_settings())
    return request.app.state.senders


@router.post("/watches/{watch_id}/resend-verification", response_model=ResendResponse, tags=["watches"])
def resend_verification(request: Request, watch_id: str = Path(...), user: User = Depends(current_user),
                        db: Session = Depends(get_db)) -> ResendResponse:
    w = _owned_watch(db, user, watch_id)
    if w.verified_at is not None:
        raise ApiProblem(409, "Conflict", "This address is already verified", "already-verified")
    token = VerificationService(db).create_token(w.id, user.id)
    if token is None:
        raise ApiProblem(429, "Too Many Requests", "Please wait before requesting another verification email", "rate-limited")
    s = get_settings()
    link = f"{s.frontend_url.rstrip('/')}/verify?watch={w.id}&token={token}"
    body = f"Confirm that you own this address and want BreachAlert to monitor it:\n{link}\n\nIf you did not request this, ignore this message."
    result = _senders(request)["email"].send(Message("email", decrypt_email(w.email_encrypted), body,
                                                     f"verify:{secrets.token_hex(6)}", "Confirm your BreachAlert watch"))
    if not result.ok:
        raise service_unavailable("Could not send the verification email")
    dev = token if (not s.is_production and s.email_provider == "mock") else None
    return ResendResponse(sent=True, dev_verification_token=dev)


@router.post("/watches/{watch_id}/verify", response_model=VerifyResponse, tags=["watches"])
def verify_watch(payload: VerifyRequest, watch_id: str = Path(...), user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> VerifyResponse:
    w = _owned_watch(db, user, watch_id)
    if not WatchService(db).verify_watch(w.id, payload.token):
        raise ApiProblem(400, "Bad Request", "Invalid or expired verification token", "invalid-token")
    db.refresh(w)
    return VerifyResponse(verified=True, verified_at=_aware(w.verified_at))


# ------------------------------------------------------------------ scans
def _queue(request: Request):
    from backend.app.jobs.job_queue import JobQueue
    from backend.app.jobs.redis_client import RedisNotConfigured, get_redis

    s = get_settings()
    try:
        if getattr(request.app.state, "redis", None) is None:
            request.app.state.redis = get_redis(s.redis_url)
    except RedisNotConfigured:
        raise service_unavailable("Scan queue is not configured (set BREACHALERT_REDIS_URL)")
    return JobQueue(request.app.state.redis, s.queue_lease_seconds)


@router.post("/watches/{watch_id}/scan", status_code=202, response_model=ScanTriggerResponse, tags=["scans"])
def trigger_scan(request: Request, watch_id: str = Path(...), user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> ScanTriggerResponse:
    w = _owned_watch(db, user, watch_id)
    if w.verified_at is None:
        raise ApiProblem(409, "Conflict", "Verify this address before scanning it", "verification-required")
    if get_settings().provider_mode == "hibp" and user.hibp_consent_at is None:
        raise ApiProblem(409, "Conflict", "Opt in to sharing your email with Have I Been Pwned first", "consent-required")
    import redis as _redis

    try:
        job = _queue(request).enqueue(w.id, kind="manual")
    except _redis.RedisError:
        raise service_unavailable("Scan queue is unavailable")
    if job is None:
        raise ApiProblem(409, "Conflict", "A scan for this address is already queued", "scan-already-queued")
    w.scan_status = ScanStatus.QUEUED
    db.commit()
    return ScanTriggerResponse(scan_id=job.id, status="queued", queued_at=datetime.now(UTC))


@router.get("/watches/{watch_id}/scans", response_model=ScanListResponse, tags=["scans"])
def list_scans(watch_id: str = Path(...), user: User = Depends(current_user), db: Session = Depends(get_db)) -> ScanListResponse:
    _owned_watch(db, user, watch_id)
    rows = db.scalars(select(Scan).where(Scan.watch_id == watch_id).order_by(Scan.requested_at.desc()).limit(50))
    items = []
    for s in rows:
        new = db.scalar(select(func.count()).select_from(Exposure)
                        .where(Exposure.watch_id == watch_id, Exposure.first_seen_at == s.completed_at)) if s.completed_at else 0
        items.append(ScanResponse(id=str(s.id), watch_id=s.watch_id, requested_at=_aware(s.requested_at),
                                  completed_at=_aware(s.completed_at), status=s.status.value, provider=s.provider,
                                  attempts=s.attempts, new_exposures=new, error=s.error))
    return ScanListResponse(items=items)


# ------------------------------------------------------------------ exposures / notifications / dashboard
@router.get("/exposures", response_model=ExposureListResponse, tags=["exposures"])
def list_exposures(watch_id: str | None = Query(None), user: User = Depends(current_user),
                   db: Session = Depends(get_db)) -> ExposureListResponse:
    return ExposureListResponse(items=[_exposure_dto(db, e, w, b, mask=True) for e, w, b in _exposure_rows(db, user, watch_id)])


@router.get("/exposures/{exposure_id}", response_model=ExposureResponse, tags=["exposures"])
def get_exposure(exposure_id: str = Path(...), user: User = Depends(current_user), db: Session = Depends(get_db)) -> ExposureResponse:
    for e, w, b in _exposure_rows(db, user):
        if e.id == exposure_id:
            return _exposure_dto(db, e, w, b, mask=False)
    raise not_found("Exposure not found")


def _notification_dto(n: Notification) -> NotificationResponse:
    return NotificationResponse(id=n.id, watch_id=n.watch_id, breach_name=n.breach_name, channel=n.channel.value,
                                status=n.status.value, created_at=_aware(n.created_at),
                                delivered_at=_aware(n.delivered_at), attempts=n.attempts)


def _owned_notifications(user: User):
    return (select(Notification).join(WatchedEmail, WatchedEmail.id == Notification.watch_id)
            .where(WatchedEmail.user_id == user.id))


@router.get("/notifications", response_model=NotificationListResponse, tags=["notifications"])
def list_notifications(user: User = Depends(current_user), db: Session = Depends(get_db)) -> NotificationListResponse:
    rows = db.scalars(_owned_notifications(user).order_by(Notification.created_at.desc()).limit(100))
    return NotificationListResponse(items=[_notification_dto(n) for n in rows])


@router.get("/notifications/{notification_id}", response_model=NotificationResponse, tags=["notifications"])
def get_notification(notification_id: str = Path(...), user: User = Depends(current_user),
                     db: Session = Depends(get_db)) -> NotificationResponse:
    n = db.scalar(_owned_notifications(user).where(Notification.id == notification_id))
    if n is None:
        raise not_found("Notification not found")
    return _notification_dto(n)


@router.get("/dashboard/summary", response_model=DashboardSummary, tags=["dashboard"])
def dashboard_summary(user: User = Depends(current_user), db: Session = Depends(get_db)) -> DashboardSummary:
    ws = WatchService(db).list_watches(user.id)
    rows = _exposure_rows(db, user)
    months = Counter(_aware(e.first_seen_at).strftime("%Y-%m") for e, _, _ in rows)
    classes = Counter(c for _, _, b in rows for c in (b.data_classes or []))
    notes = list(db.scalars(_owned_notifications(user)))
    scans = [_aware(w.last_scan_at) for w in ws if w.last_scan_at]
    return DashboardSummary(
        watches=len(ws), verified_watches=sum(1 for w in ws if w.verified_at), exposures=len(rows),
        pending_notifications=sum(1 for n in notes if n.status == NotificationStatus.PENDING),
        failed_notifications=sum(1 for n in notes if n.status == NotificationStatus.FAILED),
        last_scan_at=max(scans) if scans else None,
        exposures_by_month=[MonthCount(month=m, count=c) for m, c in sorted(months.items())],
        data_classes=[ClassCount(data_class=k, count=v) for k, v in classes.most_common(10)],
        provider_mode=get_settings().provider_mode, simulated=any(b.provider == "mock" for _, _, b in rows),
    )

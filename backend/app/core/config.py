"""Application settings (server-side env only; no secrets committed)."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="BREACHALERT_",
        extra="ignore",
    )

    app_name: str = "breachalert"
    app_env: str = Field(default="development", validation_alias="BREACHALERT_ENV")
    debug: bool = False
    log_level: str = "INFO"

    # --- authentication hardening ---
    session_ttl_seconds: int = Field(default=12 * 3600, ge=60)   # absolute lifetime
    session_idle_seconds: int = Field(default=2 * 3600, ge=60)   # inactivity timeout
    password_reset_ttl_minutes: int = Field(default=30, ge=5, le=240)
    hsts: bool | None = None  # None = send Strict-Transport-Security in production only
    cookie_secure: bool | None = None  # None = secure in production only; set true behind HTTPS in staging
    # Argon2id. Floors are OWASP's minimum; tune upwards on the target host: `python -m backend.app.dev_tools argon2-bench`
    # (aim for roughly 100-300 ms per hash). Existing hashes are upgraded transparently at the next successful login.
    argon2_time_cost: int = Field(default=4, ge=2, le=20)
    argon2_memory_kib: int = Field(default=65536, ge=19456, le=1048576)
    argon2_parallelism: int = Field(default=2, ge=1, le=16)
    argon2_max_concurrency: int = Field(default=4, ge=1, le=64)  # simultaneous hashes: bounds memory (about memory_kib each)
    audit_cleanup_interval_seconds: int = Field(default=6 * 3600, ge=60)
    throttle_backend: str = "redis"  # redis (atomic, required in production) | database (local use without Redis)
    email_verification_ttl_hours: int = Field(default=24, ge=1, le=168)
    audit_retention_days: int = Field(default=180, ge=1)
    trusted_proxy_hops: int = Field(default=0, ge=0, le=5)  # reverse proxies that append X-Forwarded-For
    frontend_url: str = "http://localhost:3000"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    database_url: str | None = None
    redis_url: str | None = None

    provider_mode: str = "mock"  # mock | hibp
    hibp_api_key: str | None = None
    hibp_user_agent: str = "BreachAlert/1.0 (dev; contact: dev@example.test)"
    hibp_base_url: str = "https://haveibeenpwned.com/api/v3"
    hibp_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    hibp_default_retry_after_seconds: int = Field(default=60, ge=1, le=3600)
    pwned_passwords_base_url: str = "https://api.pwnedpasswords.com"
    pwned_passwords_enabled: bool = True   # reject breached passwords at sign-up, reset and change (fails open)
    pwned_passwords_timeout_seconds: float = Field(default=3.0, gt=0, le=10)
    pwned_passwords_cache_ttl_seconds: int = Field(default=21600, ge=60)

    # --- Milestone 7: cache, queue, scheduler (all optional; redis_url enables them) ---
    cache_ttl_seconds: int = Field(default=3600, ge=1)  # keep below the scheduler interval
    provider_rpm: int = Field(default=10, ge=1)  # conservative; set to your HIBP plan's RPM
    queue_max_attempts: int = Field(default=5, ge=1, le=20)
    queue_max_deferrals: int = Field(default=50, ge=1)  # rate-limit deferrals before dead-letter
    queue_backoff_base_seconds: int = Field(default=30, ge=1)
    queue_backoff_max_seconds: int = Field(default=900, ge=1)
    queue_lease_seconds: int = Field(default=120, ge=5)  # crashed-worker jobs are reclaimed after this
    config_error_pause_seconds: int = Field(default=900, ge=1)  # pause provider after 401/403
    scheduler_enabled: bool = True
    scheduler_hour_utc: int = Field(default=2, ge=0, le=23)

    # --- Milestone 8: notifications (mock by default; real credentials optional) ---
    email_provider: str = "mock"  # mock | brevo
    brevo_api_key: str | None = None
    email_from: str = "alerts@breachalert.example"  # must be a sender/domain validated in Brevo
    email_from_name: str = "BreachAlert"
    # Brevo has no per-message way to disable click tracking/link rewriting. Production readiness needs a recorded decision
    # (who, when, reference, expiry, evidence or compensating control): see core/email_policy.py and docs/security.md.
    email_tracking_decision: str | None = None            # disabled_by_provider | risk_accepted
    email_tracking_decided_by: str | None = None
    email_tracking_decided_on: str | None = None          # YYYY-MM-DD
    email_tracking_reference: str | None = None           # ticket / ADR / document id
    email_tracking_observed_link_host: str | None = None  # host of the link in a REAL received email (disabled_by_provider)
    billing_provider: str = "mock"  # mock (local sandbox simulator) | stripe (TEST mode only; live keys refused)
    stripe_secret_key: str | None = None
    stripe_webhook_secret: str | None = None
    stripe_price_family: str | None = None
    billing_webhook_tolerance_seconds: int = Field(default=300, ge=30, le=900)
    sms_provider: str = "mock"  # mock | twilio
    sms_verification_per_day: int = Field(default=5, ge=1)   # phone-code texts per account per rolling 24 h (SMS pumping guard)
    sms_alerts_per_day: int = Field(default=20, ge=1)        # breach-alert texts per account per rolling 24 h (cost guard)
    twilio_account_sid: str | None = None
    twilio_auth_token: str | None = None
    twilio_from_number: str | None = None
    notify_max_attempts: int = Field(default=5, ge=1, le=20)
    notify_backoff_base_seconds: int = Field(default=60, ge=1)
    notify_backoff_max_seconds: int = Field(default=3600, ge=1)
    notify_claim_seconds: int = Field(default=120, ge=10)  # a crashed sender's claim expires after this

    @field_validator("provider_mode")
    @classmethod
    def provider_mode_allowed(cls, value: str) -> str:
        allowed = {"mock", "hibp"}
        if value not in allowed:
            raise ValueError(f"provider_mode must be one of {sorted(allowed)}")
        return value

    @field_validator("throttle_backend")
    @classmethod
    def throttle_backend_allowed(cls, value: str) -> str:
        if value not in {"redis", "database"}:
            raise ValueError("throttle_backend must be 'redis' or 'database'")
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def hsts_enabled(self) -> bool:
        return self.is_production if self.hsts is None else self.hsts

    @property
    def secure_cookies(self) -> bool:
        return self.is_production if self.cookie_secure is None else self.cookie_secure

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    return Settings()

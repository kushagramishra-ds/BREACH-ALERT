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
    cookie_secure: bool | None = None  # None = secure in production only; set true behind HTTPS in staging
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
    email_provider: str = "mock"  # mock | sendgrid
    sendgrid_api_key: str | None = None
    email_from: str = "alerts@breachalert.example"
    sms_provider: str = "mock"  # mock | twilio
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

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def secure_cookies(self) -> bool:
        return self.is_production if self.cookie_secure is None else self.cookie_secure

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    return Settings()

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
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    return Settings()

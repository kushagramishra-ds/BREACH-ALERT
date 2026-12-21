"""Redis connection helpers. Redis is required for M7 features; there is no silent fallback."""

from __future__ import annotations

import redis


class RedisNotConfigured(RuntimeError):
    pass


def get_redis(url: str | None, socket_timeout: float = 5, connect_timeout: float = 3, retries: int | None = None) -> "redis.Redis":
    """Build a client from BREACHALERT_REDIS_URL. Raises if unset."""
    if not url:
        raise RedisNotConfigured("BREACHALERT_REDIS_URL is not set; start Redis (docker compose up -d redis)")
    extra = {}
    if retries is not None:  # redis-py retries failed connections with backoff by default, which multiplies the timeout
        from redis.backoff import NoBackoff
        from redis.retry import Retry
        extra["retry"] = Retry(NoBackoff(), retries)
    return redis.Redis.from_url(url, decode_responses=True, socket_timeout=socket_timeout, socket_connect_timeout=connect_timeout, **extra)


def ping(client: "redis.Redis") -> bool:
    try:
        return bool(client.ping())
    except redis.RedisError:
        return False

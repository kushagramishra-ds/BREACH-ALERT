"""Redis connection helpers. Redis is required for M7 features; there is no silent fallback."""

from __future__ import annotations

import redis


class RedisNotConfigured(RuntimeError):
    pass


def get_redis(url: str | None) -> "redis.Redis":
    """Build a client from BREACHALERT_REDIS_URL. Raises if unset."""
    if not url:
        raise RedisNotConfigured("BREACHALERT_REDIS_URL is not set; start Redis (docker compose up -d redis)")
    return redis.Redis.from_url(url, decode_responses=True, socket_timeout=5, socket_connect_timeout=3)


def ping(client: "redis.Redis") -> bool:
    try:
        return bool(client.ping())
    except redis.RedisError:
        return False

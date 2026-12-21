"""Fixtures: every job test runs against fakeredis AND, when available, a real Redis.

Real Redis: set BREACHALERT_TEST_REDIS_URL (e.g. redis://:pw@localhost:6379/15).
That database is FLUSHED before each test, so point it at a throwaway DB number.
Without it the "real" variants are skipped with an explicit reason; they are not
silently replaced.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import redis


@pytest.fixture(params=["fake", "real"])
def r(request):
    if request.param == "fake":
        import fakeredis

        client = fakeredis.FakeRedis(decode_responses=True)
    else:
        url = os.environ.get("BREACHALERT_TEST_REDIS_URL")
        if not url:
            pytest.skip("real Redis not configured (set BREACHALERT_TEST_REDIS_URL; docker compose up -d redis)")
        client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=2)
        try:
            client.ping()
        except redis.RedisError:
            pytest.skip("BREACHALERT_TEST_REDIS_URL set but Redis is not reachable")
    client.flushdb()
    yield client
    client.flushdb()

import time
from functools import lru_cache

import redis
from django.conf import settings

_redis_down_until = 0.0


class _UnavailableRedis:
    """Fast-failing stub used during short circuit-breaker cooldown when Redis is offline."""

    def _fail(self, *args, **kwargs):
        raise ConnectionError("Redis temporarily skipped (circuit breaker active)")

    get = _fail
    set = _fail
    setex = _fail
    mget = _fail
    delete = _fail
    incr = _fail

    def pipeline(self):
        return self

    def zadd(self, *args, **kwargs):
        return self

    def zremrangebyscore(self, *args, **kwargs):
        return self

    def zcard(self, *args, **kwargs):
        return self

    def expire(self, *args, **kwargs):
        return self

    execute = _fail


@lru_cache(maxsize=1)
def _real_redis() -> redis.Redis:
    return redis.Redis.from_url(
        settings.REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=0.4,
        socket_timeout=0.4,
    )


def mark_redis_unavailable(cooldown_seconds: float = 30.0) -> None:
    global _redis_down_until
    _redis_down_until = time.monotonic() + cooldown_seconds


def get_redis() -> redis.Redis:
    """Return a shared Redis client configured from settings.REDIS_URL."""
    if time.monotonic() < _redis_down_until:
        return _UnavailableRedis()  # type: ignore[return-value]
    return _real_redis()

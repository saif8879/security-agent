import asyncio
import logging
from typing import Optional

from redis.asyncio import Redis

from backend.app.core.config import get_settings

logger = logging.getLogger(__name__)
_redis: Optional[Redis] = None


def get_redis() -> Redis:
    global _redis
    if _redis is None:
        settings = get_settings()
        _redis = Redis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            max_connections=settings.redis_max_connections,
        )
    return _redis


async def close_redis() -> None:
    global _redis
    if _redis is not None:
        await _redis.aclose()
        _redis = None


async def redis_ping(retries: int = 3, delay_seconds: float = 0.2) -> bool:
    client = get_redis()
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            return bool(await client.ping())
        except Exception as exc:  # noqa: BLE001 — surface as health failure
            last_exc = exc
            logger.warning("redis ping failed attempt=%s err=%s", attempt + 1, exc)
            await asyncio.sleep(delay_seconds * (attempt + 1))
    if last_exc:
        raise last_exc
    return False

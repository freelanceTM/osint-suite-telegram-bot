"""TTL cache for DNS / crt.sh results (audit Phase 3).

Uses Redis when REDIS_URL is configured (so it is shared across replicas and
actually justifies the redis service in docker-compose), otherwise falls back
to a bounded in-process dict. Cache failures never break a scan.
"""

from __future__ import annotations

import json
import time
from typing import Any

from core.config import get_settings
from core.logging_conf import get_logger

logger = get_logger(__name__)

_MEMORY: dict[str, tuple[float, Any]] = {}
_MEMORY_MAX = 2048
_redis_client: Any | None = None
_redis_unavailable = False


async def _get_redis() -> Any | None:
    global _redis_client, _redis_unavailable
    if _redis_unavailable:
        return None
    settings = get_settings()
    if not settings.redis_url:
        return None
    if _redis_client is not None:
        return _redis_client
    try:
        import redis.asyncio as aioredis

        client = aioredis.from_url(settings.redis_url, decode_responses=True)
        await client.ping()
        _redis_client = client
        logger.info("Cache backend: Redis")
        return _redis_client
    except Exception as exc:  # noqa: BLE001 - any redis/network error degrades to memory
        logger.warning("Redis unavailable (%s); falling back to in-process cache", exc)
        _redis_unavailable = True
        return None


def _memory_get(key: str) -> Any | None:
    entry = _MEMORY.get(key)
    if entry is None:
        return None
    expires_at, value = entry
    if expires_at < time.time():
        _MEMORY.pop(key, None)
        return None
    return value


def _memory_set(key: str, value: Any, ttl: int) -> None:
    if len(_MEMORY) >= _MEMORY_MAX:
        now = time.time()
        for k in [k for k, (exp, _) in _MEMORY.items() if exp < now][:256]:
            _MEMORY.pop(k, None)
        if len(_MEMORY) >= _MEMORY_MAX:
            _MEMORY.pop(next(iter(_MEMORY)), None)
    _MEMORY[key] = (time.time() + ttl, value)


async def cache_get(key: str) -> Any | None:
    client = await _get_redis()
    if client is not None:
        try:
            raw = await client.get(f"osint:cache:{key}")
            return json.loads(raw) if raw else None
        except Exception as exc:  # noqa: BLE001
            logger.warning("Cache read failed for %s: %s", key, exc)
            return None
    return _memory_get(key)


async def cache_set(key: str, value: Any, ttl: int) -> None:
    client = await _get_redis()
    if client is not None:
        try:
            await client.setex(f"osint:cache:{key}", ttl, json.dumps(value, ensure_ascii=False, default=str))
            return
        except Exception as exc:  # noqa: BLE001
            logger.warning("Cache write failed for %s: %s", key, exc)
            return
    _memory_set(key, value, ttl)


async def close_cache() -> None:
    global _redis_client
    if _redis_client is not None:
        try:
            await _redis_client.aclose()
        except Exception:  # noqa: BLE001, S110 - shutdown best effort
            logger.debug("Redis close failed", exc_info=True)
    _redis_client = None


def clear_memory_cache() -> None:
    _MEMORY.clear()

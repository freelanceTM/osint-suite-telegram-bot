"""Shared aiohttp client.

Audit fixes:
  * A7 — a fresh `ClientSession` was created in 6 places (no pooling, three
    different User-Agents).
  * S11 — `http://ip-api.com` is replaced by https at call sites; this client
    additionally refuses non-https downgrades on redirects for guarded fetches.
  * S3 — `safe_get()` re-validates every redirect hop against the SSRF guard.
  * DevOps — PROXY_URL is now actually honoured.
"""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

from core.config import get_settings
from core.logging_conf import get_logger
from core.netguard import SSRFError, validate_public_url

logger = get_logger(__name__)

_session: aiohttp.ClientSession | None = None
_lock = asyncio.Lock()


def _default_headers() -> dict[str, str]:
    settings = get_settings()
    return {
        "User-Agent": settings.user_agent,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
    }


async def get_session() -> aiohttp.ClientSession:
    """Process-wide pooled session."""
    global _session
    if _session is not None and not _session.closed:
        return _session
    async with _lock:
        if _session is None or _session.closed:
            settings = get_settings()
            connector = aiohttp.TCPConnector(
                limit=60,
                limit_per_host=8,
                ttl_dns_cache=300,
                enable_cleanup_closed=True,
            )
            _session = aiohttp.ClientSession(
                connector=connector,
                headers=_default_headers(),
                timeout=aiohttp.ClientTimeout(total=settings.http_timeout),
                trust_env=False,
            )
    return _session


async def close_session() -> None:
    global _session
    if _session is not None and not _session.closed:
        await _session.close()
    _session = None


def request_kwargs(**overrides: Any) -> dict[str, Any]:
    """Common kwargs (proxy support) for every outbound request."""
    settings = get_settings()
    kwargs: dict[str, Any] = {}
    if settings.proxy_url:
        kwargs["proxy"] = settings.proxy_url
    kwargs.update(overrides)
    return kwargs


class SafeResponse:
    """Minimal, already-read response snapshot (body is bounded)."""

    __slots__ = ("status", "headers", "text", "url")

    def __init__(self, status: int, headers: dict[str, str], text: str, url: str) -> None:
        self.status = status
        self.headers = headers
        self.text = text
        self.url = url


async def safe_get(
    url: str,
    *,
    max_redirects: int = 3,
    max_bytes: int = 512_000,
    timeout: float | None = None,
    headers: dict[str, str] | None = None,
    allow_private: bool | None = None,
) -> SafeResponse:
    """GET with SSRF validation on every hop and a bounded body.

    Raises SSRFError if any hop resolves to a non-public address.
    """
    session = await get_session()
    settings = get_settings()
    current = url

    for _hop in range(max_redirects + 1):
        validate_public_url(current, allow_private=allow_private)
        kwargs = request_kwargs(
            allow_redirects=False,
            timeout=aiohttp.ClientTimeout(total=timeout or settings.http_timeout),
        )
        if headers:
            kwargs["headers"] = headers

        async with session.get(current, **kwargs) as resp:
            if resp.status in {301, 302, 303, 307, 308}:
                location = resp.headers.get("Location")
                if not location:
                    body = await _read_bounded(resp, max_bytes)
                    return SafeResponse(resp.status, dict(resp.headers), body, str(resp.url))
                current = str(resp.url.join(aiohttp.client.URL(location)))
                continue

            body = await _read_bounded(resp, max_bytes)
            return SafeResponse(resp.status, dict(resp.headers), body, str(resp.url))

    raise SSRFError(f"Слишком много перенаправлений для {url}")


async def _read_bounded(resp: aiohttp.ClientResponse, max_bytes: int) -> str:
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.content.iter_chunked(16_384):
        chunks.append(chunk)
        total += len(chunk)
        if total >= max_bytes:
            break
    return b"".join(chunks).decode("utf-8", errors="ignore")

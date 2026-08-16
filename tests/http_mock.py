"""Minimal aiohttp mock.

`aioresponses` (0.7.9) is incompatible with aiohttp >= 3.14, and aiohttp had to
be upgraded because pip-audit flagged 3.13.x. Rather than downgrade a security
fix to satisfy a test helper, the suite ships its own tiny stub: it replaces the
shared session from `core.http`, so tests stay fully offline.
"""

from __future__ import annotations

import json as _json
from contextlib import asynccontextmanager
from typing import Any

import aiohttp


class MockResponse:
    def __init__(self, status: int = 200, body: str = "", payload: Any = None, headers: dict | None = None):
        self.status = status
        self._body = _json.dumps(payload) if payload is not None else body
        self.headers = headers or {}
        self.url = ""

    async def text(self, *args: Any, **kwargs: Any) -> str:
        return self._body

    async def json(self, *args: Any, **kwargs: Any) -> Any:
        return _json.loads(self._body)

    async def read(self) -> bytes:
        return self._body.encode()


class MockSession:
    """Routes GET requests by URL prefix; raises on unexpected calls."""

    def __init__(self) -> None:
        self._routes: list[tuple[str, MockResponse | Exception]] = []
        self.requests: list[str] = []
        self.default: MockResponse | None = None
        self.closed = False

    def get_route(self, url: str, **kwargs: Any) -> MockSession:
        response = MockResponse(**kwargs)
        self._routes.append((url, response))
        return self

    def error_route(self, url: str, exc: Exception) -> MockSession:
        self._routes.append((url, exc))
        return self

    def set_default(self, **kwargs: Any) -> MockSession:
        self.default = MockResponse(**kwargs)
        return self

    def _match(self, url: str) -> MockResponse | Exception:
        for pattern, response in self._routes:
            if url == pattern or url.startswith(pattern):
                return response
        if self.default is not None:
            return self.default
        raise AssertionError(f"Unexpected HTTP request in test: {url}")

    @asynccontextmanager
    async def _request(self, url: str):
        self.requests.append(url)
        result = self._match(url)
        if isinstance(result, Exception):
            raise result
        result.url = url
        yield result

    def get(self, url: str, **kwargs: Any):
        return self._request(str(url))

    def post(self, url: str, **kwargs: Any):
        return self._request(str(url))

    async def close(self) -> None:
        self.closed = True


def install(monkeypatch, session: MockSession) -> MockSession:
    """Point core.http (and everything using it) at the mock session."""

    async def fake_get_session() -> Any:
        return session

    monkeypatch.setattr("core.http.get_session", fake_get_session)
    monkeypatch.setattr("modules.username_scanner.get_session", fake_get_session, raising=False)
    monkeypatch.setattr("modules.email_scanner.get_session", fake_get_session, raising=False)
    monkeypatch.setattr("modules.domain_scanner.get_session", fake_get_session, raising=False)
    monkeypatch.setattr("modules.leak_reputation_scanner.get_session", fake_get_session, raising=False)
    monkeypatch.setattr("modules.threat_infra_scanner.get_session", fake_get_session, raising=False)
    return session


__all__ = ["MockResponse", "MockSession", "install", "aiohttp"]

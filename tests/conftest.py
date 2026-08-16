from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

os.environ.setdefault("BOT_TOKEN", "123456:TEST")
os.environ.setdefault("LOG_LEVEL", "WARNING")
os.environ.setdefault("OPEN_ACCESS", "1")


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Every test gets its own report dir, DB and clean settings cache."""
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("REPORT_TTL_SECONDS", "3600")
    monkeypatch.setenv("IDEMPOTENCY_WINDOW_SECONDS", "300")

    from core.config import reload_settings

    reload_settings()

    from core import cache

    cache.clear_memory_cache()
    yield
    reload_settings()


@pytest.fixture
async def database():
    from core import db

    await db.init_db()
    yield db
    await db.dispose_db()


@pytest.fixture(scope="session")
def event_loop_policy():
    return asyncio.DefaultEventLoopPolicy()

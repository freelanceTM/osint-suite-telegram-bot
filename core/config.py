"""Single source of truth for configuration.

Audit fix (DevOps): LOG_LEVEL and REDIS_URL were declared in .env.example but
never read; PROXY_URL was advertised and unsupported. Everything below is
actually consumed by the code.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


#: Placeholder shipped by v2.5's .env.example. Kept so an un-edited legacy
#: .env is still detected as "not configured". Not a credential.
_TOKEN_PLACEHOLDER = "YOUR_BOT_TOKEN_HERE"  # noqa: S105


def _get_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_id_set(name: str) -> frozenset[int]:
    raw = os.getenv(name, "") or ""
    ids: set[int] = set()
    for chunk in raw.replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            ids.add(int(chunk))
        except ValueError:
            continue
    return frozenset(ids)


class Settings:
    """Runtime configuration. Plain class (no I/O magic) so it is trivially testable."""

    def __init__(self) -> None:
        # --- Telegram ---
        self.bot_token: str = os.getenv("BOT_TOKEN", "").strip()

        # --- Logging ---
        self.log_level: str = (os.getenv("LOG_LEVEL", "INFO") or "INFO").strip().upper()
        self.audit_log_path: str = os.getenv("AUDIT_LOG_PATH", "").strip()

        # --- Access control (S6) ---
        # Empty ALLOWED_USER_IDS => bot refuses everyone except admins (fail closed).
        self.allowed_user_ids: frozenset[int] = _get_id_set("ALLOWED_USER_IDS")
        self.admin_user_ids: frozenset[int] = _get_id_set("ADMIN_USER_IDS")
        self.open_access: bool = _get_bool("OPEN_ACCESS", False)

        # --- Throttling (S6) ---
        self.rate_limit_per_minute: int = _get_int("RATE_LIMIT_PER_MINUTE", 10)
        self.max_concurrent_scans: int = _get_int("MAX_CONCURRENT_SCANS", 4)
        self.max_concurrent_scans_per_user: int = _get_int("MAX_CONCURRENT_SCANS_PER_USER", 1)

        # --- Storage ---
        self.report_dir: Path = Path(os.getenv("REPORT_DIR", "/tmp/osint_reports"))  # noqa: S108
        self.report_ttl_seconds: int = _get_int("REPORT_TTL_SECONDS", 3600)
        self.database_url: str = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./data/osint.db").strip()
        self.redis_url: str = os.getenv("REDIS_URL", "").strip()

        # --- Caching / idempotency ---
        self.cache_ttl_dns: int = _get_int("CACHE_TTL_DNS", 300)
        self.cache_ttl_crtsh: int = _get_int("CACHE_TTL_CRTSH", 3600)
        self.idempotency_window_seconds: int = _get_int("IDEMPOTENCY_WINDOW_SECONDS", 300)

        # --- Networking ---
        self.proxy_url: str = os.getenv("PROXY_URL", "").strip()
        self.http_timeout: float = float(_get_int("HTTP_TIMEOUT_SECONDS", 8))
        self.user_agent: str = os.getenv(
            "USER_AGENT",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        )
        self.allow_private_targets: bool = _get_bool("ALLOW_PRIVATE_TARGETS", False)

        # --- EXIF limits (S14) ---
        self.max_image_bytes: int = _get_int("MAX_IMAGE_BYTES", 12 * 1024 * 1024)
        self.max_image_pixels: int = _get_int("MAX_IMAGE_PIXELS", 50_000_000)

        # --- External engines / API keys ---
        self.enable_sherlock: bool = _get_bool("ENABLE_SHERLOCK", True)
        self.enable_holehe: bool = _get_bool("ENABLE_HOLEHE", True)
        self.sherlock_timeout: int = _get_int("SHERLOCK_TIMEOUT_SECONDS", 180)
        self.holehe_timeout: int = _get_int("HOLEHE_TIMEOUT_SECONDS", 60)

        self.hibp_api_key: str = os.getenv("HIBP_API_KEY", "").strip()
        self.shodan_api_key: str = os.getenv("SHODAN_API_KEY", "").strip()
        self.abuseipdb_api_key: str = os.getenv("ABUSEIPDB_API_KEY", "").strip()

        # --- GHunt (see audit: needs authenticated cookies) ---
        self.enable_ghunt: bool = _get_bool("ENABLE_GHUNT", False)

    @property
    def token_is_configured(self) -> bool:
        return bool(self.bot_token) and self.bot_token != _TOKEN_PLACEHOLDER

    def is_allowed(self, user_id: int) -> bool:
        if self.open_access:
            return True
        return user_id in self.allowed_user_ids or user_id in self.admin_user_ids

    def is_admin(self, user_id: int) -> bool:
        return user_id in self.admin_user_ids


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reload_settings() -> Settings:
    """Used by tests after monkeypatching environment variables."""
    get_settings.cache_clear()
    return get_settings()

"""Entry point.

Audit fixes:
  * README's `python3 bot/main.py` never worked (`No module named 'bot'`).
    The project is a real package now: `python -m bot.main` or `osint-bot`.
  * LOG_LEVEL and REDIS_URL are actually used (RedisStorage for FSM when
    configured, MemoryStorage otherwise, with a loud warning).
  * Access control + throttling middlewares are installed (S6).
  * A background janitor purges expired reports (S9) and old personal data.
  * Graceful shutdown closes the HTTP session, Redis and the DB engine.
"""

from __future__ import annotations

import asyncio
import contextlib

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BotCommand

from bot.handlers import catalog, search, start
from bot.middlewares import AccessMiddleware, ThrottlingMiddleware
from core import db, report_store
from core.cache import close_cache
from core.config import get_settings
from core.http import close_session
from core.logging_conf import audit_event, get_logger, setup_logging

setup_logging()
logger = get_logger("OSINT_Bot")

COMMANDS = [
    BotCommand(command="start", description="Главное меню"),
    BotCommand(command="catalog", description="Каталог OSINT-инструментов"),
    BotCommand(command="scan", description="Автопоиск по любой цели"),
    BotCommand(command="user", description="Поиск по никнейму"),
    BotCommand(command="sherlock", description="Глубокий поиск (если установлен)"),
    BotCommand(command="email", description="Проверка email"),
    BotCommand(command="leak", description="Утечки и репутация"),
    BotCommand(command="domain", description="Домен, DNS, субдомены"),
    BotCommand(command="shodan", description="IP: порты и CVE"),
    BotCommand(command="phone", description="Номер телефона"),
    BotCommand(command="google", description="Google: ручные ссылки"),
    BotCommand(command="status", description="Состояние модулей"),
    BotCommand(command="privacy", description="Хранение данных"),
    BotCommand(command="delete_my_data", description="Удалить мои данные"),
    BotCommand(command="help", description="Справка"),
]


def build_storage():
    """RedisStorage when REDIS_URL is set — otherwise state dies on restart."""
    settings = get_settings()
    if not settings.redis_url:
        logger.warning(
            "REDIS_URL не задан — FSM хранится в памяти. При перезапуске "
            "пользователи потеряют состояние диалога, масштабирование невозможно."
        )
        return MemoryStorage()
    try:
        from aiogram.fsm.storage.redis import RedisStorage

        storage = RedisStorage.from_url(settings.redis_url)
        logger.info("FSM storage: Redis")
        return storage
    except Exception as exc:  # noqa: BLE001
        logger.error("Не удалось подключить RedisStorage (%s) — переключаюсь на MemoryStorage", exc)
        return MemoryStorage()


async def janitor(interval: int = 300) -> None:
    """Periodic cleanup: expired dossiers (S9) + personal-data retention."""
    settings = get_settings()
    while True:
        try:
            await asyncio.sleep(interval)
            removed = report_store.purge_expired()
            if removed:
                audit_event("reports_purged", count=removed, ttl_seconds=settings.report_ttl_seconds)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("Janitor iteration failed")


async def main() -> None:
    settings = get_settings()

    if not settings.token_is_configured:
        logger.error("BOT_TOKEN не установлен — укажите его в .env")
        print("\n[!] ОШИБКА: укажите BOT_TOKEN в .env\n")
        return

    if not settings.open_access and not settings.allowed_user_ids and not settings.admin_user_ids:
        logger.error(
            "Ни ALLOWED_USER_IDS, ни ADMIN_USER_IDS не заданы, а OPEN_ACCESS=0 — "
            "бот никого не пропустит. Укажите свой Telegram ID в .env."
        )

    await db.init_db()
    report_store.purge_expired()

    bot = Bot(token=settings.bot_token, default=DefaultBotProperties(parse_mode="HTML"))
    dp = Dispatcher(storage=build_storage())

    # Order matters: access first, then throttling.
    for observer in (dp.message, dp.callback_query):
        observer.middleware(AccessMiddleware())
        observer.middleware(ThrottlingMiddleware())

    dp.include_router(start.router)
    dp.include_router(catalog.router)
    dp.include_router(search.router)

    await bot.set_my_commands(COMMANDS)
    janitor_task = asyncio.create_task(janitor())

    logger.info("🚀 OSINT Suite Bot v3.0 запущен (доступ: %s)", "открытый" if settings.open_access else "whitelist")
    audit_event("bot_started", open_access=settings.open_access, allowed=len(settings.allowed_user_ids))

    try:
        await dp.start_polling(bot)
    finally:
        janitor_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await janitor_task
        await close_session()
        await close_cache()
        await db.dispose_db()
        await bot.session.close()
        logger.info("Остановлен, ресурсы освобождены.")


def run() -> None:
    """Console-script entry point (`osint-bot`) and `python -m bot.main`."""
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Бот остановлен пользователем.")


if __name__ == "__main__":
    run()

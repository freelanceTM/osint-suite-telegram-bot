"""Access control + throttling (audit S6, High).

The original bot had no authentication and no rate limiting at all: anyone who
found it could run unlimited scans, burn the host's IP reputation on GitHub /
crt.sh / ip-api and spawn unbounded subprocesses.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, Message, TelegramObject, User

from core.config import get_settings
from core.logging_conf import audit_event, get_logger

logger = get_logger(__name__)

ACCESS_DENIED_TEXT = (
    "🚫 <b>Доступ запрещён</b>\n\n"
    "Этот бот работает в режиме закрытого доступа: он обрабатывает персональные данные "
    "третьих лиц, поэтому список пользователей ограничен.\n\n"
    "Ваш ID: <code>{user_id}</code> — передайте его администратору для добавления в whitelist."
)

THROTTLE_TEXT = (
    "⏳ <b>Слишком много запросов</b>\n\n"
    "Лимит: {limit} запросов в минуту. Повторите через {retry} с.\n"
    "<i>Ограничение защищает внешние источники (GitHub API, crt.sh) от бана по IP.</i>"
)


def _extract_user(event: TelegramObject) -> User | None:
    return getattr(event, "from_user", None)


class AccessMiddleware(BaseMiddleware):
    """Whitelist gate. Fails closed: empty whitelist => nobody but admins."""

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        user = _extract_user(event)
        if user is None:
            return await handler(event, data)

        settings = get_settings()
        if not settings.is_allowed(user.id):
            audit_event(
                "access_denied",
                user_id=user.id,
                username=user.username,
                event_type=type(event).__name__,
            )
            text = ACCESS_DENIED_TEXT.format(user_id=user.id)
            if isinstance(event, Message):
                await event.answer(text, parse_mode="HTML")
            elif isinstance(event, CallbackQuery):
                await event.answer("Доступ запрещён", show_alert=True)
            return None

        data["is_admin"] = settings.is_admin(user.id)
        return await handler(event, data)


class ThrottlingMiddleware(BaseMiddleware):
    """Sliding-window rate limit per user."""

    def __init__(self, limit_per_minute: int | None = None) -> None:
        self._limit = limit_per_minute
        self._hits: dict[int, deque[float]] = defaultdict(deque)

    @property
    def limit(self) -> int:
        if self._limit is not None:
            return self._limit
        return get_settings().rate_limit_per_minute

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        user = _extract_user(event)
        if user is None:
            return await handler(event, data)

        limit = self.limit
        if limit <= 0:
            return await handler(event, data)

        now = time.monotonic()
        window = self._hits[user.id]
        while window and now - window[0] > 60.0:
            window.popleft()

        if len(window) >= limit:
            retry = max(1, int(60 - (now - window[0])))
            audit_event("throttled", user_id=user.id, limit=limit, retry_after=retry)
            if isinstance(event, Message):
                await event.answer(THROTTLE_TEXT.format(limit=limit, retry=retry), parse_mode="HTML")
            elif isinstance(event, CallbackQuery):
                await event.answer(f"Лимит {limit}/мин. Подождите {retry} с.", show_alert=True)
            return None

        window.append(now)
        return await handler(event, data)

"""Safe accessors for aiogram optionals.

mypy surfaced real runtime hazards here:
  * `CallbackQuery.message` is `Message | InaccessibleMessage | None` — editing
    an old menu (older than 48h, or after the message was deleted) raises
    AttributeError and kills the handler.
  * `Message.from_user` is Optional (channel posts), and every handler used
    `message.from_user.id` unguarded.
"""

from __future__ import annotations

from typing import Any

from aiogram.types import CallbackQuery, InaccessibleMessage, Message

from core.logging_conf import get_logger

logger = get_logger(__name__)


def user_id_of(event: Message | CallbackQuery) -> int | None:
    user = getattr(event, "from_user", None)
    return user.id if user is not None else None


def require_user_id(event: Message | CallbackQuery) -> int:
    user_id = user_id_of(event)
    if user_id is None:
        raise ValueError("Событие без пользователя (канал/аноним) не поддерживается")
    return user_id


def accessible_message(call: CallbackQuery) -> Message | None:
    message = call.message
    if message is None or isinstance(message, InaccessibleMessage):
        return None
    return message


async def edit_or_send(call: CallbackQuery, text: str, **kwargs: Any) -> None:
    """Edit the menu in place; fall back to a new message when it is gone."""
    message = accessible_message(call)
    if message is not None:
        try:
            await message.edit_text(text, **kwargs)
            return
        except Exception as exc:  # noqa: BLE001 - message may be unmodified/too old
            logger.debug("edit_text failed (%s); sending a new message", exc)
            try:
                await message.answer(text, **kwargs)
                return
            except Exception:  # noqa: BLE001
                logger.exception("Cannot send replacement message")
                return

    if call.bot is not None and call.from_user is not None:
        try:
            await call.bot.send_message(call.from_user.id, text, **kwargs)
        except Exception:  # noqa: BLE001
            logger.exception("Cannot deliver message to %s", call.from_user.id)

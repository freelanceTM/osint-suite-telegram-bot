"""Scan handlers.

Audit fixes:
  * S1/S2 — `get_html_<scan_id>` now verifies ownership via core.report_store.
  * S5 (crash path) — the status message is sent inside try/except and in HTML
    mode, so an unbalanced '*' or backtick in the target can no longer make the
    bot answer nothing.
  * S6 — global + per-user concurrency semaphores around scans.
  * A4/A5 — HTML dossier is rendered on demand; the path lives in one place.
  * A11 — F.photo / F.document handlers are bound to the EXIF state instead of
    hijacking every image in the chat.
  * Phase 3 — idempotency: repeating the same target within the window reuses
    the previous result instead of re-scanning.
"""

from __future__ import annotations

import asyncio
import io
from collections import defaultdict

from aiogram import Bot, F, Router, types
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.types import BufferedInputFile

from bot.keyboards.menus import (
    get_cancel_keyboard,
    get_email_engine_keyboard,
    get_main_menu_keyboard,
    get_report_actions_keyboard,
    get_username_engine_keyboard,
)
from bot.states import ScanStates
from bot.utils import accessible_message, edit_or_send, require_user_id
from core import db, report_store
from core.config import get_settings
from core.engine import OSINTEngine
from core.formatters import ReportFormatter, esc
from core.logging_conf import audit_event, get_logger
from core.models import ScanReport, TargetType
from modules.username_scanner import UsernameScanner

logger = get_logger(__name__)
router = Router()

_global_semaphore: asyncio.Semaphore | None = None
_user_semaphores: dict[int, asyncio.Semaphore] = defaultdict(
    lambda: asyncio.Semaphore(get_settings().max_concurrent_scans_per_user)
)


def _get_global_semaphore() -> asyncio.Semaphore:
    global _global_semaphore
    if _global_semaphore is None:
        _global_semaphore = asyncio.Semaphore(get_settings().max_concurrent_scans)
    return _global_semaphore


async def execute_and_reply_scan(
    message: types.Message,
    user_id: int,
    target: str,
    scan_type: TargetType,
    mode: str = "fast",
    extra_data: bytes | None = None,
    state: FSMContext | None = None,
) -> None:
    if state is not None:
        await state.clear()

    settings = get_settings()

    # Status message: HTML + escaped, inside try/except (audit S5/S10).
    try:
        status_msg = await message.answer(
            f"⏳ <b>Запуск сканирования…</b>\n"
            f"🎯 Цель: <code>{esc(target)}</code>\n"
            f"⚙️ Модуль: <code>{esc(scan_type.value.upper())}</code>",
            parse_mode="HTML",
        )
    except Exception:  # noqa: BLE001
        logger.exception("Cannot send status message")
        return

    user_sem = _user_semaphores[user_id]
    if user_sem.locked():
        await status_msg.edit_text(
            "⚠️ У вас уже выполняется сканирование. Дождитесь его завершения.",
            parse_mode="HTML",
            reply_markup=get_main_menu_keyboard(),
        )
        return

    try:
        async with user_sem, _get_global_semaphore():
            # Idempotency (Phase 3): reuse a recent identical scan.
            if extra_data is None:
                try:
                    recent = await db.find_recent_scan(
                        user_id, target, scan_type.value, settings.idempotency_window_seconds
                    )
                except Exception:  # noqa: BLE001 - DB must never break a scan
                    recent = None
                    logger.exception("Idempotency lookup failed")
                if recent is not None:
                    await status_msg.edit_text(
                        f"♻️ <b>Недавний результат</b> (ID <code>{esc(recent.id)}</code>)\n"
                        f"Цель: <code>{esc(recent.target)}</code>\n"
                        f"Подтверждено: {recent.total_found} из {recent.total_scanned}\n\n"
                        f"<i>Повторный запуск для той же цели доступен через "
                        f"{settings.idempotency_window_seconds // 60} мин.</i>",
                        parse_mode="HTML",
                        reply_markup=get_report_actions_keyboard(recent.id),
                    )
                    audit_event("scan_deduplicated", user_id=user_id, scan_id=recent.id, target=target)
                    return

            report: ScanReport = await OSINTEngine.run_scan(
                target=target, scan_type=scan_type, mode=mode, extra_data=extra_data, owner_id=user_id
            )

        text = ReportFormatter.format_telegram_html(report)

        try:
            await db.record_scan(report, user_id)
        except Exception:  # noqa: BLE001
            logger.exception("Cannot persist scan %s", report.scan_id)

        # Render + store the dossier so the download button has something to serve.
        try:
            html_doc = ReportFormatter.generate_html_dossier(report)
            report_store.save_report(report.scan_id, user_id, report.target, html_doc)
        except OSError:
            logger.exception("Cannot store dossier for %s", report.scan_id)

        await status_msg.edit_text(
            text,
            reply_markup=get_report_actions_keyboard(report.scan_id),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )

    except Exception as exc:  # noqa: BLE001
        logger.exception("Scan failed for %r", target)
        try:
            await status_msg.edit_text(
                f"❌ <b>Ошибка при сканировании.</b>\n<code>{esc(type(exc).__name__)}</code>\n"
                f"<i>Подробности записаны в журнал сервера.</i>",
                reply_markup=get_main_menu_keyboard(),
                parse_mode="HTML",
            )
        except Exception:  # noqa: BLE001
            logger.exception("Cannot deliver error message")


# --------------------------------------------------------------- menu callbacks
@router.callback_query(F.data == "cat_username")
async def cb_cat_username(call: types.CallbackQuery) -> None:
    sherlock = UsernameScanner.sherlock_available() and get_settings().enable_sherlock
    note = (
        "• <b>Sherlock Deep</b>: сотни сайтов, 1–3 минуты\n"
        if sherlock
        else "• <i>Sherlock не установлен — доступен только быстрый режим</i>\n"
    )
    await edit_or_send(
        call,
        "👤 <b>Поиск по никнейму</b>\n\n• <b>Быстрый</b>: 14 источников с достоверной проверкой (~2–8 с)\n" + note,
        reply_markup=get_username_engine_keyboard(sherlock),
        parse_mode="HTML",
    )
    await call.answer()


@router.callback_query(F.data == "engine_usr_fast")
async def cb_engine_usr_fast(call: types.CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ScanStates.waiting_for_username)
    await edit_or_send(
        call,
        "⚡ Введите <b>никнейм</b>:\n\n<i>Например: durov, torvalds</i>",
        reply_markup=get_cancel_keyboard(),
        parse_mode="HTML",
    )
    await call.answer()


@router.callback_query(F.data == "engine_usr_sherlock")
async def cb_engine_usr_sherlock(call: types.CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ScanStates.waiting_for_username_sherlock)
    await edit_or_send(
        call,
        "🔍 Введите <b>никнейм</b> для глубокого поиска Sherlock.\n<i>Это может занять 1–3 минуты.</i>",
        reply_markup=get_cancel_keyboard(),
        parse_mode="HTML",
    )
    await call.answer()


@router.callback_query(F.data == "cat_email")
async def cb_cat_email(call: types.CallbackQuery) -> None:
    await edit_or_send(
        call,
        "📧 <b>Проверка Email</b>\n\n"
        "• <b>holehe</b>: регистрации в ~120 сервисах\n"
        "• <b>Утечки</b>: EmailRep + HIBP (HIBP требует API-ключ)\n"
        "• <b>Google</b>: только ручные ссылки",
        reply_markup=get_email_engine_keyboard(),
        parse_mode="HTML",
    )
    await call.answer()


def _simple_prompt(state_value, text: str):
    async def handler(call: types.CallbackQuery, state: FSMContext) -> None:
        await state.set_state(state_value)
        await edit_or_send(call, text, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
        await call.answer()

    return handler


router.callback_query.register(
    _simple_prompt(ScanStates.waiting_for_email, "📧 Введите <b>email</b> для проверки регистраций:"),
    F.data == "engine_email_holehe",
)
router.callback_query.register(
    _simple_prompt(ScanStates.waiting_for_leak_email, "🛡 Введите <b>email</b> для проверки утечек и репутации:"),
    F.data == "engine_email_leaks",
)
router.callback_query.register(
    _simple_prompt(
        ScanStates.waiting_for_domain,
        "🌐 Введите <b>домен</b>:\n\n<i>Например: telegram.org</i>\n"
        "<i>Внутренние адреса (localhost, 10.x, 169.254.x) заблокированы.</i>",
    ),
    F.data == "cat_domain",
)
router.callback_query.register(
    _simple_prompt(
        ScanStates.waiting_for_infra,
        "🎯 Введите <b>IP или хост</b>:\n\n<i>Например: 1.1.1.1</i>\n<i>Проверяется Shodan InternetDB (без ключа).</i>",
    ),
    F.data == "cat_infra",
)
router.callback_query.register(
    _simple_prompt(ScanStates.waiting_for_phone, "📱 Введите <b>номер телефона</b> в формате +79991234567:"),
    F.data == "cat_phone",
)
router.callback_query.register(
    _simple_prompt(
        ScanStates.waiting_for_google,
        "🔎 Введите <b>Gmail-адрес</b>.\n<i>Автоматический GHunt отключён: вернутся ссылки для ручной проверки.</i>",
    ),
    F.data == "cat_google",
)
router.callback_query.register(
    _simple_prompt(ScanStates.waiting_for_auto, "⚡ Введите <b>любую цель</b> — тип определится автоматически:"),
    F.data == "cat_auto",
)


@router.callback_query(F.data == "cat_exif")
async def cb_cat_exif(call: types.CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ScanStates.waiting_for_exif)
    await edit_or_send(
        call,
        "📷 <b>Анализ EXIF</b>\n\n"
        "Отправьте изображение <b>файлом (документом)</b>.\n\n"
        "⚠️ <i>Если отправить как «фото», Telegram сожмёт файл и удалит EXIF — "
        "GPS и модель камеры будут недоступны.</i>",
        reply_markup=get_cancel_keyboard(),
        parse_mode="HTML",
    )
    await call.answer()


# ------------------------------------------------------------------- downloads
@router.callback_query(F.data.startswith("get_html_"))
async def cb_get_html(call: types.CallbackQuery) -> None:
    scan_id = (call.data or "").removeprefix("get_html_")
    user_id = call.from_user.id
    try:
        stored = report_store.load_report(scan_id, user_id)
    except report_store.ReportAccessDenied:
        # Same message as "not found": no existence oracle (audit attack sim.).
        audit_event("report_access_denied", user_id=user_id, scan_id=scan_id)
        logger.warning("IDOR attempt: user %s requested report %s", user_id, scan_id)
        await call.answer("Отчёт не найден или срок хранения истёк.", show_alert=True)
        return
    except report_store.ReportNotFound:
        await call.answer("Отчёт не найден или срок хранения истёк.", show_alert=True)
        return

    try:
        payload = stored.path.read_bytes()
    except OSError:
        logger.exception("Cannot read stored report %s", scan_id)
        await call.answer("Не удалось прочитать отчёт.", show_alert=True)
        return

    document = BufferedInputFile(payload, filename=f"OSINT_Dossier_{scan_id[:12]}.html")
    target_message = accessible_message(call)
    if target_message is None:
        await call.answer("Сообщение недоступно, повторите поиск.", show_alert=True)
        return
    await target_message.answer_document(
        document=document,
        caption=f"📄 HTML-досье\nЦель: <code>{esc(stored.target)}</code>",
        parse_mode="HTML",
    )
    audit_event("report_downloaded", user_id=user_id, scan_id=scan_id)
    await call.answer("Отчёт отправлен")


# ------------------------------------------------------------- image handlers
# A11: bound to the EXIF state only — no longer hijacks every photo in the chat.
@router.message(ScanStates.waiting_for_exif, F.photo)
async def process_photo_input(message: types.Message, bot: Bot, state: FSMContext) -> None:
    if not message.photo:
        return
    user_id = require_user_id(message)
    photo = message.photo[-1]
    settings = get_settings()
    if photo.file_size and photo.file_size > settings.max_image_bytes:
        await message.answer("⚠️ Файл слишком большой.", parse_mode="HTML")
        return

    buffer = io.BytesIO()
    await bot.download(photo, destination=buffer)
    await message.answer(
        "ℹ️ <i>Это сжатое фото — Telegram обычно удаляет из него EXIF. "
        "Для полного анализа отправьте файл документом.</i>",
        parse_mode="HTML",
    )
    await execute_and_reply_scan(
        message,
        user_id,
        target=f"photo_{photo.file_unique_id}.jpg",
        scan_type=TargetType.EXIF,
        extra_data=buffer.getvalue(),
        state=state,
    )


@router.message(ScanStates.waiting_for_exif, F.document)
async def process_document_input(message: types.Message, bot: Bot, state: FSMContext) -> None:
    doc = message.document
    if doc is None:
        return
    user_id = require_user_id(message)
    settings = get_settings()
    if not (doc.mime_type or "").startswith("image/"):
        await message.answer("⚠️ Отправьте изображение (JPEG, PNG, TIFF).", parse_mode="HTML")
        return
    if doc.file_size and doc.file_size > settings.max_image_bytes:
        await message.answer(
            f"⚠️ Файл слишком большой ({doc.file_size // 1024} КБ, лимит {settings.max_image_bytes // 1024} КБ).",
            parse_mode="HTML",
        )
        return

    buffer = io.BytesIO()
    await bot.download(doc, destination=buffer)
    await execute_and_reply_scan(
        message,
        user_id,
        target=doc.file_name or "image.jpg",
        scan_type=TargetType.EXIF,
        extra_data=buffer.getvalue(),
        state=state,
    )


# ------------------------------------------------------------------ FSM inputs
def _fsm_handler(scan_type: TargetType, mode: str = "fast"):
    async def handler(message: types.Message, state: FSMContext) -> None:
        await execute_and_reply_scan(
            message, require_user_id(message), (message.text or "").strip(), scan_type, mode=mode, state=state
        )

    return handler


router.message.register(_fsm_handler(TargetType.USERNAME, "fast"), ScanStates.waiting_for_username, F.text)
router.message.register(_fsm_handler(TargetType.USERNAME, "sherlock"), ScanStates.waiting_for_username_sherlock, F.text)
router.message.register(_fsm_handler(TargetType.EMAIL), ScanStates.waiting_for_email, F.text)
router.message.register(_fsm_handler(TargetType.LEAK_REPUTATION), ScanStates.waiting_for_leak_email, F.text)
router.message.register(_fsm_handler(TargetType.DOMAIN), ScanStates.waiting_for_domain, F.text)
router.message.register(_fsm_handler(TargetType.INFRA_IOT), ScanStates.waiting_for_infra, F.text)
router.message.register(_fsm_handler(TargetType.PHONE), ScanStates.waiting_for_phone, F.text)
router.message.register(_fsm_handler(TargetType.GOOGLE), ScanStates.waiting_for_google, F.text)


@router.message(ScanStates.waiting_for_auto, F.text)
async def process_fsm_auto(message: types.Message, state: FSMContext) -> None:
    target = (message.text or "").strip()
    await execute_and_reply_scan(
        message, require_user_id(message), target, OSINTEngine.detect_target_type(target), state=state
    )


# --------------------------------------------------------------------- commands
def _command_handler(scan_type: TargetType | None, usage: str, mode: str = "fast"):
    async def handler(message: types.Message, state: FSMContext) -> None:
        parts = (message.text or "").split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            await message.answer(f"⚠️ Использование: <code>{esc(usage)}</code>", parse_mode="HTML")
            return
        target = parts[1].strip()
        resolved = scan_type or OSINTEngine.detect_target_type(target)
        await execute_and_reply_scan(message, require_user_id(message), target, resolved, mode=mode, state=state)

    return handler


router.message.register(_command_handler(None, "/scan <цель>"), Command("scan"))
router.message.register(_command_handler(TargetType.USERNAME, "/user <ник>"), Command("user"))
router.message.register(_command_handler(TargetType.USERNAME, "/sherlock <ник>", mode="sherlock"), Command("sherlock"))
router.message.register(_command_handler(TargetType.EMAIL, "/email <почта>"), Command("email"))
router.message.register(_command_handler(TargetType.LEAK_REPUTATION, "/leak <почта>"), Command("leak"))
router.message.register(_command_handler(TargetType.DOMAIN, "/domain <домен>"), Command("domain"))
router.message.register(_command_handler(TargetType.INFRA_IOT, "/shodan <IP>"), Command("shodan"))
router.message.register(_command_handler(TargetType.PHONE, "/phone <номер>"), Command("phone"))
router.message.register(_command_handler(TargetType.GOOGLE, "/google <email>"), Command("google"))

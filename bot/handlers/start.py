"""Start / help / privacy handlers.

Audit fixes:
  * The `osint_links` callback had no button anywhere (dead handler) — it is now
    reachable from the catalog.
  * GDPR Art. 17 / 152-ФЗ: `/delete_my_data` + a privacy screen; the bot states
    what it stores and for how long.
  * All texts use HTML parse mode (S10).
"""

from __future__ import annotations

from aiogram import F, Router, types
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext

from bot.keyboards.menus import (
    get_cancel_keyboard,
    get_delete_confirm_keyboard,
    get_main_menu_keyboard,
    get_privacy_keyboard,
)
from bot.utils import edit_or_send, require_user_id, user_id_of
from core import db, report_store
from core.config import get_settings
from core.logging_conf import audit_event, get_logger
from modules.email_scanner import EmailScanner
from modules.username_scanner import UsernameScanner

logger = get_logger(__name__)
router = Router()

WELCOME_TEXT = """🛡 <b>OSINT Suite Bot v3.0</b>

Инструмент разведки по открытым источникам. Показывает <b>только то, что реально проверил</b>.

🔍 <b>Автоматическая проверка:</b>
• <b>Username</b> — 14 источников с достоверной детекцией (GitHub, GitLab, Reddit, Keybase, Telegram…)
• <b>Email</b> — MX/SPF/DMARC, Gravatar, регистрации через holehe
• <b>Domain</b> — DNS, субдомены crt.sh, GeoIP, заголовки безопасности
• <b>IP / IoT</b> — Shodan InternetDB (порты, CVE)
• <b>Phone</b> — оператор, регион, тип линии (offline)
• <b>EXIF</b> — GPS, камера, дата съёмки

🔗 Остальные сервисы (Censys, IntelX, PimEyes…) выдаются как <b>ссылки для ручной проверки</b> и
<b>не считаются находками</b>.

👇 Выберите категорию или используйте команду."""

HELP_TEXT = """📖 <b>Команды</b>

• <code>/scan &lt;цель&gt;</code> — автоопределение типа
• <code>/user &lt;ник&gt;</code> — быстрый поиск (14 источников)
• <code>/sherlock &lt;ник&gt;</code> — глубокий поиск (если установлен)
• <code>/email &lt;почта&gt;</code> — регистрации + DNS + Gravatar
• <code>/leak &lt;почта&gt;</code> — EmailRep + HIBP (нужен ключ)
• <code>/domain &lt;домен&gt;</code> — DNS, субдомены, HTTP
• <code>/shodan &lt;IP&gt;</code> — порты и CVE
• <code>/phone &lt;номер&gt;</code> — оператор и регион
• <code>/google &lt;email&gt;</code> — ручные ссылки
• <code>/privacy</code> — какие данные хранятся
• <code>/delete_my_data</code> — удалить все свои данные

<b>Статусы в отчёте:</b>
✅ подтверждено запросом · 🔗 ссылка для ручной проверки · 🟡 источник недоступен/лимит

⚠️ <i>Используйте строго в рамках законодательства.</i>"""

PRIVACY_TEXT = """🔒 <b>Приватность и хранение данных</b>

<b>Что хранится:</b>
• ваш Telegram ID и username;
• история сканирований (цель, тип, время, число находок);
• HTML-досье во временном каталоге.

<b>Сколько:</b>
• досье — {ttl} мин, затем автоматически удаляются;
• записи в БД — до вашего запроса на удаление.

<b>Кто видит отчёты:</b> только вы. Загрузка чужого досье блокируется проверкой владельца.

<b>Важно:</b> бот обрабатывает данные третьих лиц. Ответственность за законность запросов — на вас.

Удалить всё: <code>/delete_my_data</code>"""

LINKS_TEXT = """📚 <b>Полезные коллекции OSINT</b>

• <a href="https://github.com/jivoi/awesome-osint">Awesome OSINT</a>
• <a href="https://github.com/WebBreacher/WhatsMyName">WhatsMyName</a>
• <a href="https://github.com/smicallef/spiderfoot">SpiderFoot</a>
• <a href="https://github.com/lanmaster53/recon-ng">Recon-ng</a>
• <a href="https://www.maltego.com/">Maltego</a>"""


@router.message(CommandStart())
async def cmd_start(message: types.Message, state: FSMContext) -> None:
    await state.clear()
    user_id = user_id_of(message)
    if user_id is None:
        return
    username = message.from_user.username if message.from_user else None
    await db.upsert_user(user_id, username, get_settings().is_admin(user_id))
    await message.answer(WELCOME_TEXT, reply_markup=get_main_menu_keyboard(), parse_mode="HTML")


@router.message(Command("help"))
async def cmd_help(message: types.Message) -> None:
    await message.answer(HELP_TEXT, parse_mode="HTML")


@router.message(Command("status"))
async def cmd_status(message: types.Message) -> None:
    settings = get_settings()
    scans = await db.count_user_scans(require_user_id(message))
    await message.answer(
        "📊 <b>Состояние системы</b>\n\n"
        f"• Sherlock: {'✅ доступен' if UsernameScanner.sherlock_available() else '❌ не установлен'}\n"
        f"• holehe: {'✅ доступен' if EmailScanner.holehe_available() else '❌ не установлен'}\n"
        f"• HIBP API-ключ: {'✅ задан' if settings.hibp_api_key else '❌ нет (проверка утечек недоступна)'}\n"
        f"• AbuseIPDB ключ: {'✅ задан' if settings.abuseipdb_api_key else '❌ нет'}\n"
        f"• Redis: {'✅ настроен' if settings.redis_url else '⚠️ не задан (FSM в памяти)'}\n"
        f"• Ваших сканирований: {scans}\n"
        f"• Лимит: {settings.rate_limit_per_minute}/мин",
        parse_mode="HTML",
    )


@router.message(Command("privacy"))
async def cmd_privacy(message: types.Message) -> None:
    ttl = max(1, get_settings().report_ttl_seconds // 60)
    await message.answer(PRIVACY_TEXT.format(ttl=ttl), reply_markup=get_privacy_keyboard(), parse_mode="HTML")


@router.message(Command("delete_my_data"))
async def cmd_delete_my_data(message: types.Message) -> None:
    await message.answer(
        "🗑 <b>Удаление данных</b>\n\nБудут безвозвратно удалены все ваши сканирования, "
        "результаты и сохранённые досье. Продолжить?",
        reply_markup=get_delete_confirm_keyboard(),
        parse_mode="HTML",
    )


@router.callback_query(F.data == "delete_my_data_confirm")
async def cb_delete_confirm(call: types.CallbackQuery) -> None:
    await edit_or_send(
        call,
        "🗑 <b>Подтвердите удаление</b>\n\nДействие необратимо.",
        reply_markup=get_delete_confirm_keyboard(),
        parse_mode="HTML",
    )
    await call.answer()


@router.callback_query(F.data == "delete_my_data_do")
async def cb_delete_do(call: types.CallbackQuery) -> None:
    user_id = call.from_user.id
    files = report_store.purge_user(user_id)
    try:
        rows = await db.delete_user_data(user_id)
    except Exception:  # noqa: BLE001
        logger.exception("Erasure failed for %s", user_id)
        await call.answer("Ошибка удаления, попробуйте позже", show_alert=True)
        return

    audit_event("user_data_erased", user_id=user_id, files=files, **rows)
    await edit_or_send(
        call,
        "✅ <b>Данные удалены</b>\n\n"
        f"• Сканирований: {rows['scans']}\n"
        f"• Записей результатов: {rows['results']}\n"
        f"• Файлов досье: {files}\n\n"
        "<i>Записи в журнале аудита сохраняются в обезличенном виде как того требует "
        "законодательство о безопасности.</i>",
        reply_markup=get_main_menu_keyboard(),
        parse_mode="HTML",
    )
    await call.answer("Удалено")


@router.callback_query(F.data == "privacy_menu")
async def cb_privacy(call: types.CallbackQuery) -> None:
    ttl = max(1, get_settings().report_ttl_seconds // 60)
    await edit_or_send(call, PRIVACY_TEXT.format(ttl=ttl), reply_markup=get_privacy_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data == "main_menu")
async def cb_main_menu(call: types.CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await edit_or_send(call, WELCOME_TEXT, reply_markup=get_main_menu_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data == "help_menu")
async def cb_help_menu(call: types.CallbackQuery) -> None:
    await edit_or_send(call, HELP_TEXT, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data == "osint_links")
async def cb_osint_links(call: types.CallbackQuery) -> None:
    await edit_or_send(
        call, LINKS_TEXT, reply_markup=get_cancel_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()

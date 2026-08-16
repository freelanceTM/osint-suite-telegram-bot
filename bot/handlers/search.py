import asyncio
import io
import os
from aiogram import Router, types, F, Bot
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.types import FSInputFile
from bot.states import ScanStates
from bot.keyboards.menus import (
    get_main_menu_keyboard,
    get_username_engine_keyboard,
    get_email_engine_keyboard,
    get_report_actions_keyboard,
    get_cancel_keyboard
)
from core.models import TargetType
from core.formatters import ReportFormatter
from core.engine import OSINTEngine

router = Router()


async def execute_and_reply_scan(
    message_or_call, 
    target: str, 
    scan_type: TargetType, 
    mode: str = "fast",
    extra_data = None,
    state: FSMContext = None
):
    """
    Unified function to process scanning with dynamic status updates and report delivery.
    """
    if state:
        await state.clear()

    if isinstance(message_or_call, types.CallbackQuery):
        msg = message_or_call.message
    else:
        msg = message_or_call

    status_msg = await msg.answer(
        f"⏳ **Запуск OSINT-сканирования...**\n"
        f"🎯 *Цель:* `{target}`\n"
        f"⚙️ *Модуль:* `{scan_type.value.upper()}`\n"
        f"📡 _Опрашиваем базы данных и внешние источники..._",
        parse_mode="Markdown"
    )

    try:
        report, html_file_path = await OSINTEngine.run_scan(
            target=target, 
            scan_type=scan_type, 
            mode=mode,
            extra_data=extra_data
        )
        tg_text = ReportFormatter.format_telegram_markdown(report)
        reply_kb = get_report_actions_keyboard(report.scan_id)

        await status_msg.edit_text(
            tg_text,
            reply_markup=reply_kb,
            parse_mode="Markdown",
            disable_web_page_preview=True
        )

    except Exception as e:
        await status_msg.edit_text(
            f"❌ **Произошла ошибка при выполнении сканирования:**\n`{str(e)}`",
            reply_markup=get_main_menu_keyboard(),
            parse_mode="Markdown"
        )


# --- Callback Menu Handlers ---

@router.callback_query(F.data == "cat_username")
async def cb_cat_username(call: types.CallbackQuery):
    await call.message.edit_text(
        "👤 **Поиск профилей по никнейму (Username)**\n\n"
        "Выберите движок поиска:\n"
        "• **Быстрый:** 2-4 секунды (Топ-30 популярных платформ)\n"
        "• **Sherlock Deep:** 30-60 секунд (400+ сервисов)",
        reply_markup=get_username_engine_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "engine_usr_fast")
async def cb_engine_usr_fast(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_username)
    await call.message.edit_text(
        "⚡ Введите **никнейм (username)** для быстрого поиска:\n\n_Например: `durov`, `elonmusk` или `torvalds`_",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "engine_usr_sherlock")
async def cb_engine_usr_sherlock(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_username_sherlock)
    await call.message.edit_text(
        "🔍 Введите **никнейм (username)** для глубокого поиска Sherlock (400+ сайтов):",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_email")
async def cb_cat_email(call: types.CallbackQuery):
    await call.message.edit_text(
        "📧 **Поиск и проверка по Email адресу**\n\n"
        "Выберите режим проверки:\n"
        "• **Holehe Scan:** поиск привязанных сервисов (120+ сайтов)\n"
        "• **Утечки & Репутация:** HIBP, EmailRep.io, стилер-логи, IntelX\n"
        "• **Google Recon:** GHunt анализ сервисов и Google Maps",
        reply_markup=get_email_engine_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "engine_email_holehe")
async def cb_engine_email_holehe(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_email)
    await call.message.edit_text(
        "📧 Введите **Email-адрес** для проверки регистраций в сервисах (Holehe):",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "engine_email_leaks")
async def cb_engine_email_leaks(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_leak_email)
    await call.message.edit_text(
        "🛡 Введите **Email-адрес** для проверки в базах утечек, стилерах и репутации (HIBP/EmailRep):",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_domain")
async def cb_cat_domain(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_domain)
    await call.message.edit_text(
        "🌐 Введите **Домен** для анализа субдоменов (crt.sh), DNS-записей и GeoIP:\n\n_Например: `telegram.org` или `github.com`_",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_infra")
async def cb_cat_infra(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_infra)
    await call.message.edit_text(
        "🎯 Введите **IP-адрес или Хост** для анализа через Shodan, Censys, ZoomEye и AbuseIPDB:\n\n_Например: `8.8.8.8` или `1.1.1.1`_",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_phone")
async def cb_cat_phone(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_phone)
    await call.message.edit_text(
        "📱 Введите **Номер телефона** (в международном формате):\n\n_Например: `+79991234567` или `+12025550123`_",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_google")
async def cb_cat_google(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_google)
    await call.message.edit_text(
        "🎯 Введите **Google / Gmail адрес** для поиска ID и отзывов GHunt:\n\n_Например: `target@gmail.com`_",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_exif")
async def cb_cat_exif(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_exif)
    await call.message.edit_text(
        "📷 **Анализ метаданных EXIF и поиск лиц (PimEyes)**\n\n"
        "Отправьте фотографию боту **в виде файла (документа без сжатия)** или как фото.\n"
        "Бот извлечет GPS координаты (ссылка на Google Карты), модель камеры, дату и ссылки для обратного поиска лиц.",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data == "cat_auto")
async def cb_cat_auto(call: types.CallbackQuery, state: FSMContext):
    await state.set_state(ScanStates.waiting_for_auto)
    await call.message.edit_text(
        "⚡ Введите **любую цель** (ник, почту, домен, IP или телефон) — бот автоматически определит тип и запустит сканирование:",
        reply_markup=get_cancel_keyboard(),
        parse_mode="Markdown"
    )
    await call.answer()

@router.callback_query(F.data.startswith("get_html_"))
async def cb_get_html(call: types.CallbackQuery):
    scan_id = call.data.replace("get_html_", "")
    html_path = f"/tmp/osint_reports/osint_report_{scan_id}.html"
    
    if os.path.exists(html_path):
        document = FSInputFile(html_path, filename=f"OSINT_Dossier_{scan_id}.html")
        await call.message.answer_document(
            document=document,
            caption=f"📄 **Полное интерактивное HTML-досье (ID: `{scan_id}`)**\n\nОткройте в любом браузере на ПК или телефоне.",
            parse_mode="Markdown"
        )
        await call.answer("Отчет отправлен!")
    else:
        await call.answer("Файл отчета не найден или срок его хранения истек.", show_alert=True)


# --- Image & Photo Handlers for EXIF & Face Search ---

@router.message(F.photo)
async def process_photo_input(message: types.Message, bot: Bot, state: FSMContext):
    photo = message.photo[-1]
    file_io = io.BytesIO()
    await bot.download(photo, destination=file_io)
    image_bytes = file_io.getvalue()

    await execute_and_reply_scan(
        message, 
        target=f"photo_{photo.file_unique_id}.jpg", 
        scan_type=TargetType.EXIF, 
        extra_data=image_bytes,
        state=state
    )

@router.message(F.document)
async def process_document_input(message: types.Message, bot: Bot, state: FSMContext):
    doc = message.document
    if doc.mime_type and doc.mime_type.startswith("image/"):
        file_io = io.BytesIO()
        await bot.download(doc, destination=file_io)
        image_bytes = file_io.getvalue()

        await execute_and_reply_scan(
            message, 
            target=doc.file_name or "image.jpg", 
            scan_type=TargetType.EXIF, 
            extra_data=image_bytes,
            state=state
        )
    else:
        await message.answer("⚠️ Для анализа EXIF отправьте файл изображения (JPEG, PNG, TIFF).")


# --- FSM State Input Processors ---

@router.message(ScanStates.waiting_for_username)
async def process_fsm_username(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.USERNAME, mode="fast", state=state)

@router.message(ScanStates.waiting_for_username_sherlock)
async def process_fsm_username_sherlock(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.USERNAME, mode="sherlock", state=state)

@router.message(ScanStates.waiting_for_email)
async def process_fsm_email(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.EMAIL, state=state)

@router.message(ScanStates.waiting_for_leak_email)
async def process_fsm_leak_email(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.LEAK_REPUTATION, state=state)

@router.message(ScanStates.waiting_for_domain)
async def process_fsm_domain(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.DOMAIN, state=state)

@router.message(ScanStates.waiting_for_infra)
async def process_fsm_infra(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.INFRA_IOT, state=state)

@router.message(ScanStates.waiting_for_phone)
async def process_fsm_phone(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.PHONE, state=state)

@router.message(ScanStates.waiting_for_google)
async def process_fsm_google(message: types.Message, state: FSMContext):
    await execute_and_reply_scan(message, target=message.text.strip(), scan_type=TargetType.GOOGLE, state=state)

@router.message(ScanStates.waiting_for_auto)
async def process_fsm_auto(message: types.Message, state: FSMContext):
    target = message.text.strip()
    scan_type = OSINTEngine.detect_target_type(target)
    await execute_and_reply_scan(message, target=target, scan_type=scan_type, state=state)


# --- Direct Command Handlers ---

@router.message(Command("scan"))
async def cmd_scan(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/scan <ник | email | домен | телефон | IP>`", parse_mode="Markdown")
        return
    target = args[1].strip()
    scan_type = OSINTEngine.detect_target_type(target)
    await execute_and_reply_scan(message, target=target, scan_type=scan_type, state=state)

@router.message(Command("user"))
async def cmd_user(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/user <никнейм>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.USERNAME, mode="fast", state=state)

@router.message(Command("sherlock"))
async def cmd_sherlock(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/sherlock <никнейм>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.USERNAME, mode="sherlock", state=state)

@router.message(Command("email"))
async def cmd_email(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/email <адрес_почты>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.EMAIL, state=state)

@router.message(Command("leak"))
async def cmd_leak(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/leak <адрес_почты>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.LEAK_REPUTATION, state=state)

@router.message(Command("domain"))
async def cmd_domain(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/domain <домен>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.DOMAIN, state=state)

@router.message(Command("shodan"))
async def cmd_shodan(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/shodan <IP_адрес>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.INFRA_IOT, state=state)

@router.message(Command("phone"))
async def cmd_phone(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/phone <номер_телефона>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.PHONE, state=state)

@router.message(Command("google"))
async def cmd_google(message: types.Message, state: FSMContext):
    args = message.text.split(maxsplit=1)
    if len(args) < 2:
        await message.answer("⚠️ Использование: `/google <gmail_адрес>`", parse_mode="Markdown")
        return
    await execute_and_reply_scan(message, target=args[1].strip(), scan_type=TargetType.GOOGLE, state=state)

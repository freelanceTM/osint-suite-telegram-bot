from __future__ import annotations

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup


def get_main_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="👤 Никнеймы", callback_data="cat_username"),
                InlineKeyboardButton(text="📧 Email", callback_data="cat_email"),
            ],
            [
                InlineKeyboardButton(text="🌐 Домены & DNS", callback_data="cat_domain"),
                InlineKeyboardButton(text="📱 Телефоны", callback_data="cat_phone"),
            ],
            [
                InlineKeyboardButton(text="🎯 IP / IoT (Shodan)", callback_data="cat_infra"),
                InlineKeyboardButton(text="📷 EXIF фото", callback_data="cat_exif"),
            ],
            [
                InlineKeyboardButton(text="📚 Каталог инструментов", callback_data="catalog_main"),
                InlineKeyboardButton(text="🤖 Telegram OSINT", callback_data="catalog_tg_bots"),
            ],
            [
                InlineKeyboardButton(text="⚡ Авто-определение", callback_data="cat_auto"),
                InlineKeyboardButton(text="ℹ️ Справка", callback_data="help_menu"),
            ],
            [
                InlineKeyboardButton(text="🔒 Мои данные / удаление", callback_data="privacy_menu"),
            ],
        ]
    )


def get_catalog_main_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📚 Сборники", callback_data="catview_collections"),
                InlineKeyboardButton(text="🔍 Никнеймы", callback_data="catview_usernames"),
            ],
            [
                InlineKeyboardButton(text="📧 Email & Утечки", callback_data="catview_emails"),
                InlineKeyboardButton(text="📞 Телефоны", callback_data="catview_phones"),
            ],
            [
                InlineKeyboardButton(text="🌐 Фреймворки", callback_data="catview_frameworks"),
                InlineKeyboardButton(text="🎯 Устройства & IoT", callback_data="catview_devices"),
            ],
            [
                InlineKeyboardButton(text="🕵️ Утилиты", callback_data="catview_utils"),
                InlineKeyboardButton(text="🤖 Боты", callback_data="catalog_tg_bots"),
            ],
            [InlineKeyboardButton(text="🔙 В главное меню", callback_data="main_menu")],
        ]
    )


def get_username_engine_keyboard(sherlock_enabled: bool = True) -> InlineKeyboardMarkup:
    """Deep-scan button is only shown when Sherlock is actually available."""
    rows = [[InlineKeyboardButton(text="⚡ Быстрый поиск (14 источников)", callback_data="engine_usr_fast")]]
    if sherlock_enabled:
        rows.append([InlineKeyboardButton(text="🔍 Sherlock Deep (медленно)", callback_data="engine_usr_sherlock")])
    rows.append([InlineKeyboardButton(text="🔙 Главное меню", callback_data="main_menu")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def get_email_engine_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🔍 Регистрации (holehe)", callback_data="engine_email_holehe")],
            [InlineKeyboardButton(text="🛡 Утечки и репутация", callback_data="engine_email_leaks")],
            [InlineKeyboardButton(text="🔎 Google (ручные ссылки)", callback_data="cat_google")],
            [InlineKeyboardButton(text="🔙 Главное меню", callback_data="main_menu")],
        ]
    )


def get_report_actions_keyboard(scan_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📥 Скачать HTML-досье", callback_data=f"get_html_{scan_id}"),
                InlineKeyboardButton(text="🔄 Новый поиск", callback_data="main_menu"),
            ]
        ]
    )


def get_cancel_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="❌ Отмена", callback_data="main_menu")]])


def get_privacy_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🗑 Удалить все мои данные", callback_data="delete_my_data_confirm")],
            [InlineKeyboardButton(text="🔙 Главное меню", callback_data="main_menu")],
        ]
    )


def get_delete_confirm_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="✅ Да, удалить безвозвратно", callback_data="delete_my_data_do")],
            [InlineKeyboardButton(text="🔙 Отмена", callback_data="main_menu")],
        ]
    )

from aiogram.types import InlineKeyboardMarkup, InlineKeyboardButton


def get_main_menu_keyboard() -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="👤 Никнеймы (Sherlock/Maigret)", callback_data="cat_username"),
                InlineKeyboardButton(text="📧 Email & Утечки (Holehe/HIBP)", callback_data="cat_email"),
            ],
            [
                InlineKeyboardButton(text="🌐 Домены & DNS (crt.sh/Харвестер)", callback_data="cat_domain"),
                InlineKeyboardButton(text="📱 Номера (PhoneInfoga/Truecaller)", callback_data="cat_phone"),
            ],
            [
                InlineKeyboardButton(text="🎯 IoT & Сеть (Shodan/Censys)", callback_data="cat_infra"),
                InlineKeyboardButton(text="📷 EXIF & Лица (PimEyes/GPS)", callback_data="cat_exif"),
            ],
            [
                InlineKeyboardButton(text="📚 Каталог инструментов (100+)", callback_data="catalog_main"),
                InlineKeyboardButton(text="🤖 Telegram OSINT & Боты", callback_data="catalog_tg_bots"),
            ],
            [
                InlineKeyboardButton(text="⚡ Авто-сканирование", callback_data="cat_auto"),
                InlineKeyboardButton(text="ℹ️ Справка и Команды", callback_data="help_menu"),
            ]
        ]
    )
    return keyboard


def get_catalog_main_keyboard() -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📚 Сборники & Каталоги", callback_data="catview_collections"),
                InlineKeyboardButton(text="🔍 Никнеймы & Профили", callback_data="catview_usernames"),
            ],
            [
                InlineKeyboardButton(text="📧 Email & Утечки", callback_data="catview_emails"),
                InlineKeyboardButton(text="📞 Телефоны & Связь", callback_data="catview_phones"),
            ],
            [
                InlineKeyboardButton(text="🌐 Фреймворки & Сборщики", callback_data="catview_frameworks"),
                InlineKeyboardButton(text="🎯 Устройства & IoT", callback_data="catview_devices"),
            ],
            [
                InlineKeyboardButton(text="🕵️ Утилиты & Расширения", callback_data="catview_utils"),
                InlineKeyboardButton(text="🤖 Боты & Telegram OSINT", callback_data="catalog_tg_bots"),
            ],
            [
                InlineKeyboardButton(text="🔙 В главное меню", callback_data="main_menu")
            ]
        ]
    )
    return keyboard


def get_username_engine_keyboard() -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="⚡ Быстрый поиск (2-4 сек)", callback_data="engine_usr_fast"),
                InlineKeyboardButton(text="🔍 Sherlock Deep (400+ сайтов)", callback_data="engine_usr_sherlock"),
            ],
            [
                InlineKeyboardButton(text="🔙 Главное меню", callback_data="main_menu")
            ]
        ]
    )
    return keyboard


def get_email_engine_keyboard() -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔍 Holehe Scan (120+ сервисов)", callback_data="engine_email_holehe"),
                InlineKeyboardButton(text="🛡 Утечки & HIBP & Репутация", callback_data="engine_email_leaks"),
            ],
            [
                InlineKeyboardButton(text="🎯 GHunt Google Recon", callback_data="cat_google"),
                InlineKeyboardButton(text="🔙 Главное меню", callback_data="main_menu")
            ]
        ]
    )
    return keyboard


def get_report_actions_keyboard(scan_id: str) -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📥 Скачать HTML-досье", callback_data=f"get_html_{scan_id}"),
                InlineKeyboardButton(text="🔄 Новый поиск", callback_data="main_menu"),
            ]
        ]
    )
    return keyboard


def get_cancel_keyboard() -> InlineKeyboardMarkup:
    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="❌ Отмена", callback_data="main_menu")
            ]
        ]
    )
    return keyboard

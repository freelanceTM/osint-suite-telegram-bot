from aiogram import F, Router, types
from aiogram.filters import Command

from bot.keyboards.menus import get_catalog_main_keyboard
from bot.utils import edit_or_send

router = Router()

CATALOG_TEXT = """📚 <b>Интерактивный каталог OSINT-инструментов и фреймворков</b>

Здесь собраны прямые ссылки, репозитории GitHub и веб-сервисы по ключевым категориям расследований.

<i>Выберите категорию ниже для просмотра карточек инструментов:</i>"""

COLLECTIONS_TEXT = """📚 <b>Сборники, Каталоги и Методологии OSINT:</b>

• <a href="https://osintframework.com/">OSINT Framework</a> — интерактивная ментальная карта сотен утилит по категориям.
• <a href="https://github.com/jivoi/awesome-osint">Awesome OSINT</a> — классический курируемый список инструментов на GitHub.
• <a href="https://github.com/rescenic/osint-kit">OSINT-Kit</a> — мощная коллекция инструментов для расследований.
• <a href="https://giriaryan694-a11y.github.io/ary.osint">ary.osint</a> — веб-портал с 100+ инструментами в одном интерфейсе.
• <a href="https://github.com/yogsec/One-Liner-OSINT">One-Liner OSINT</a> — коллекция быстрых однострочных команд терминала.
• <a href="https://bellingcat.gitbook.io/toolkit/">Bellingcat Online Toolkit</a> — подборка инструментов от журналистов-расследователей."""

USERNAMES_TEXT = """🔍 <b>Поиск по Никнейму (Usernames & Accounts):</b>

• <a href="https://github.com/sherlock-project/sherlock">Sherlock</a> — поиск профилей по username на 400+ сайтах.
• <a href="https://github.com/soxoj/maigret">Maigret</a> — глубокий сбор досье по нику, проверка 3000+ сайтов без API.
• <a href="https://github.com/p1ngul1n0/blackbird">Blackbird</a> — ультрабыстрый асинхронный поиск по никнейму.
• <a href="https://whatsmyname.app/">WhatsMyName</a> — веб-утилита и база сигнатур поиска username."""

EMAILS_TEXT = """📧 <b>Поиск по Email и Базам Утечек:</b>

• <a href="https://haveibeenpwned.com/">Have I Been Pwned</a> — глобальная база 14+ млрд утекших аккаунтов.
• <a href="https://github.com/megadose/holehe">Holehe</a> — проверка регистраций почты на 120+ сайтах без отправки писем.
• <a href="https://emailrep.io/">EmailRep.io</a> — проверка репутации, подозрительности и спам-активности почты.
• <a href="https://tools.epieos.com/">Epieos</a> — поиск скрытых Google ID, отзывов на Картах и альбомов.
• <a href="https://hunter.io/">Hunter.io</a> — поиск корпоративных email по домену компании.
• <a href="https://github.com/martinvigo/email2phonenumber">Email2PhoneNumber</a> — сбор номеров со страниц восстановления доступа.
• <a href="https://intelx.io/">IntelX</a> — поиск по утечкам, Darknet, Tor, пастам.
• <a href="https://dehashed.com/">DeHashed</a> / <a href="https://leakpeek.com/">LeakPeek</a> — базы скомпрометированных учетных данных.
• <a href="https://leakradar.io/">LeakRadar</a> — сканирование логов стилеров (RedLine, Vidar, Racoon)."""

PHONES_TEXT = """📞 <b>Поиск по Номеру Телефона:</b>

• <a href="https://github.com/sundowndev/phoneinfoga">PhoneInfoga</a> — сканирование телефонных номеров с использованием Google Dorks.
• <a href="https://www.truecaller.com/">Truecaller</a> — глобальный телефонный справочник и определение владельца.
• <b>Встроенный модуль бота:</b> Определение оператора, страны, часового пояса, типа линии и генерация прямых ссылок WhatsApp/Telegram."""

FRAMEWORKS_TEXT = """🌐 <b>Универсальные OSINT-фреймворки:</b>

• <a href="https://github.com/smicallef/spiderfoot">SpiderFoot</a> — автоматизация разведки по 300+ источникам данных.
• <a href="https://github.com/lanmaster53/recon-ng">Recon-ng</a> — модульный фреймворк для сбора информации и OSINT.
• <a href="https://github.com/laramies/theHarvester">theHarvester</a> — сбор email, субдоменов, IP и имен сотрудников.
• <a href="https://www.maltego.com/">Maltego</a> — промышленный инструмент визуализации графов связей.
• <a href="https://github.com/DotX-47/OSINT-V2">OSINT-V2</a> — терминальный комплекс разведки на Python.
• <a href="https://github.com/OpenOSINT/OpenOSINT">OpenOSINT</a> — AI-агент с 16 модулями для расследований."""

DEVICES_TEXT = """🎯 <b>Поиск Устройств, Инфраструктуры и IoT:</b>

• <a href="https://www.shodan.io/">Shodan</a> — поисковик по подключенным к интернету устройствам, серверам и IoT.
• <a href="https://search.censys.io/">Censys</a> — сканер хостов, SSL/TLS сертификатов и сетевых служб.
• <a href="https://www.zoomeye.org/">ZoomEye</a> — азиатский аналог Shodan для анализа уязвимостей и компонентов.
• <a href="https://dnsdumpster.com/">DNSDumpster</a> — построение топологии DNS и поиск скрытых субдоменов.
• <a href="https://www.abuseipdb.com/">AbuseIPDB</a> — проверка IP на вредоносную активность и жалобы на спам/DDoS.
• <a href="https://www.criminalip.io/">CriminalIP</a> — CTI-поисковик уязвимостей и скоринг IP."""

UTILS_TEXT = """🕵️ <b>Утилиты, Расширения и Метаданные:</b>

• <a href="https://exiftool.org/">ExifTool</a> — чтение метаданных изображений, GPS-координат и моделей камер.
• <a href="https://github.com/ninoseki/mitaka">Mitaka</a> — расширение для браузера для быстрого OSINT по IP, URL, хешам.
• <a href="https://chrome.google.com/webstore">Sputnik</a> — расширение для поиска по IP, доменам и индикаторам компрометации.
• <a href="https://grabify.link/">Grabify</a> / <a href="https://iplogger.org/">IP Logger</a> — анализ и отслеживание IP-адресов.
• <a href="https://github.com/NetSpecter-OSINT/NetSpecter">NetSpecter</a> — браузерный OSINT для WHOIS, DNS, SSL.
• <a href="https://github.com/ElevenPaths/FOCA">FOCA</a> — анализ метаданных офисных документов и PDF.
• <a href="https://github.com/The-OSINT-Newsletter/bouncer">Bouncer</a> — извлечение прямых ID профилей соцсетей.
• <a href="https://pimeyes.com/">PimEyes</a> — AI-поисковик людей и похожих лиц по фотографии."""

TG_BOTS_TEXT = """🤖 <b>Инструменты для Telegram и Полезные Боты:</b>

• <a href="https://github.com/DarkAngelbot/OSINT-Telegram">OSINT-Angel Framework</a> — специализированный фреймворк для Telegram.
• <b>Специализированные боты в Telegram:</b>
  • <code>@xx3738373_bot</code> — поиск по открытым базам
  • <code>@UniversalSearchSmartBot</code> — поиск профилей и утечек
  • <code>@LeakCheck1_bot</code> — быстрая проверка утечек паролей
  • <code>@Vbib_bot</code> — поиск профилей Facebook по привязкам

⚠️ <i>Регулярно проверяйте актуальность и безопасность сторонних ботов!</i>"""


@router.message(Command("catalog"))
async def cmd_catalog(message: types.Message):
    await message.answer(CATALOG_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML")


@router.callback_query(F.data == "catalog_main")
async def cb_catalog_main(call: types.CallbackQuery):
    await edit_or_send(call, CATALOG_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data == "catview_collections")
async def cb_catview_collections(call: types.CallbackQuery):
    await edit_or_send(
        call,
        COLLECTIONS_TEXT,
        reply_markup=get_catalog_main_keyboard(),
        parse_mode="HTML",
        disable_web_page_preview=True,
    )
    await call.answer()


@router.callback_query(F.data == "catview_usernames")
async def cb_catview_usernames(call: types.CallbackQuery):
    await edit_or_send(
        call, USERNAMES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()


@router.callback_query(F.data == "catview_emails")
async def cb_catview_emails(call: types.CallbackQuery):
    await edit_or_send(
        call, EMAILS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()


@router.callback_query(F.data == "catview_phones")
async def cb_catview_phones(call: types.CallbackQuery):
    await edit_or_send(
        call, PHONES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()


@router.callback_query(F.data == "catview_frameworks")
async def cb_catview_frameworks(call: types.CallbackQuery):
    await edit_or_send(
        call,
        FRAMEWORKS_TEXT,
        reply_markup=get_catalog_main_keyboard(),
        parse_mode="HTML",
        disable_web_page_preview=True,
    )
    await call.answer()


@router.callback_query(F.data == "catview_devices")
async def cb_catview_devices(call: types.CallbackQuery):
    await edit_or_send(
        call, DEVICES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()


@router.callback_query(F.data == "catview_utils")
async def cb_catview_utils(call: types.CallbackQuery):
    await edit_or_send(
        call, UTILS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()


@router.callback_query(F.data == "catalog_tg_bots")
async def cb_catalog_tg_bots(call: types.CallbackQuery):
    await edit_or_send(
        call, TG_BOTS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="HTML", disable_web_page_preview=True
    )
    await call.answer()

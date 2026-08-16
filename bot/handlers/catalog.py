from aiogram import Router, types, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from bot.keyboards.menus import get_catalog_main_keyboard, get_cancel_keyboard

router = Router()

CATALOG_TEXT = """📚 **Интерактивный каталог OSINT-инструментов и фреймворков**

Здесь собраны прямые ссылки, репозитории GitHub и веб-сервисы по ключевым категориям расследований.

_Выберите категорию ниже для просмотра карточек инструментов:_"""

COLLECTIONS_TEXT = """📚 **Сборники, Каталоги и Методологии OSINT:**

• [OSINT Framework](https://osintframework.com/) — интерактивная ментальная карта сотен утилит по категориям.
• [Awesome OSINT](https://github.com/jivoi/awesome-osint) — классический курируемый список инструментов на GitHub.
• [OSINT-Kit](https://github.com/rescenic/osint-kit) — мощная коллекция инструментов для расследований.
• [ary.osint](https://giriaryan694-a11y.github.io/ary.osint) — веб-портал с 100+ инструментами в одном интерфейсе.
• [One-Liner OSINT](https://github.com/yogsec/One-Liner-OSINT) — коллекция быстрых однострочных команд терминала.
• [Bellingcat Online Toolkit](https://bellingcat.gitbook.io/toolkit/) — подборка инструментов от журналистов-расследователей."""

USERNAMES_TEXT = """🔍 **Поиск по Никнейму (Usernames & Accounts):**

• [Sherlock](https://github.com/sherlock-project/sherlock) — поиск профилей по username на 400+ сайтах.
• [Maigret](https://github.com/soxoj/maigret) — глубокий сбор досье по нику, проверка 3000+ сайтов без API.
• [Blackbird](https://github.com/p1ngul1n0/blackbird) — ультрабыстрый асинхронный поиск по никнейму.
• [WhatsMyName](https://whatsmyname.app/) — веб-утилита и база сигнатур поиска username."""

EMAILS_TEXT = """📧 **Поиск по Email и Базам Утечек:**

• [Have I Been Pwned](https://haveibeenpwned.com/) — глобальная база 14+ млрд утекших аккаунтов.
• [Holehe](https://github.com/megadose/holehe) — проверка регистраций почты на 120+ сайтах без отправки писем.
• [EmailRep.io](https://emailrep.io/) — проверка репутации, подозрительности и спам-активности почты.
• [Epieos](https://tools.epieos.com/) — поиск скрытых Google ID, отзывов на Картах и альбомов.
• [Hunter.io](https://hunter.io/) — поиск корпоративных email по домену компании.
• [Email2PhoneNumber](https://github.com/martinvigo/email2phonenumber) — сбор номеров со страниц восстановления доступа.
• [IntelX](https://intelx.io/) — поиск по утечкам, Darknet, Tor, пастам.
• [DeHashed](https://dehashed.com/) / [LeakPeek](https://leakpeek.com/) — базы скомпрометированных учетных данных.
• [LeakRadar](https://leakradar.io/) — сканирование логов стилеров (RedLine, Vidar, Racoon)."""

PHONES_TEXT = """📞 **Поиск по Номеру Телефона:**

• [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) — сканирование телефонных номеров с использованием Google Dorks.
• [Truecaller](https://www.truecaller.com/) — глобальный телефонный справочник и определение владельца.
• **Встроенный модуль бота:** Определение оператора, страны, часового пояса, типа линии и генерация прямых ссылок WhatsApp/Telegram."""

FRAMEWORKS_TEXT = """🌐 **Универсальные OSINT-фреймворки:**

• [SpiderFoot](https://github.com/smicallef/spiderfoot) — автоматизация разведки по 300+ источникам данных.
• [Recon-ng](https://github.com/lanmaster53/recon-ng) — модульный фреймворк для сбора информации и OSINT.
• [theHarvester](https://github.com/laramies/theHarvester) — сбор email, субдоменов, IP и имен сотрудников.
• [Maltego](https://www.maltego.com/) — промышленный инструмент визуализации графов связей.
• [OSINT-V2](https://github.com/DotX-47/OSINT-V2) — терминальный комплекс разведки на Python.
• [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT) — AI-агент с 16 модулями для расследований."""

DEVICES_TEXT = """🎯 **Поиск Устройств, Инфраструктуры и IoT:**

• [Shodan](https://www.shodan.io/) — поисковик по подключенным к интернету устройствам, серверам и IoT.
• [Censys](https://search.censys.io/) — сканер хостов, SSL/TLS сертификатов и сетевых служб.
• [ZoomEye](https://www.zoomeye.org/) — азиатский аналог Shodan для анализа уязвимостей и компонентов.
• [DNSDumpster](https://dnsdumpster.com/) — построение топологии DNS и поиск скрытых субдоменов.
• [AbuseIPDB](https://www.abuseipdb.com/) — проверка IP на вредоносную активность и жалобы на спам/DDoS.
• [CriminalIP](https://www.criminalip.io/) — CTI-поисковик уязвимостей и скоринг IP."""

UTILS_TEXT = """🕵️ **Утилиты, Расширения и Метаданные:**

• [ExifTool](https://exiftool.org/) — чтение метаданных изображений, GPS-координат и моделей камер.
• [Mitaka](https://github.com/ninoseki/mitaka) — расширение для браузера для быстрого OSINT по IP, URL, хешам.
• [Sputnik](https://chrome.google.com/webstore) — расширение для поиска по IP, доменам и индикаторам компрометации.
• [Grabify](https://grabify.link/) / [IP Logger](https://iplogger.org/) — анализ и отслеживание IP-адресов.
• [NetSpecter](https://github.com/NetSpecter-OSINT/NetSpecter) — браузерный OSINT для WHOIS, DNS, SSL.
• [FOCA](https://github.com/ElevenPaths/FOCA) — анализ метаданных офисных документов и PDF.
• [Bouncer](https://github.com/The-OSINT-Newsletter/bouncer) — извлечение прямых ID профилей соцсетей.
• [PimEyes](https://pimeyes.com/) — AI-поисковик людей и похожих лиц по фотографии."""

TG_BOTS_TEXT = """🤖 **Инструменты для Telegram и Полезные Боты:**

• [OSINT-Angel Framework](https://github.com/DarkAngelbot/OSINT-Telegram) — специализированный фреймворк для Telegram.
• **Специализированные боты в Telegram:**
  • `@xx3738373_bot` — поиск по открытым базам
  • `@UniversalSearchSmartBot` — поиск профилей и утечек
  • `@LeakCheck1_bot` — быстрая проверка утечек паролей
  • `@Vbib_bot` — поиск профилей Facebook по привязкам

⚠️ _Регулярно проверяйте актуальность и безопасность сторонних ботов!_"""

@router.message(Command("catalog"))
async def cmd_catalog(message: types.Message):
    await message.answer(CATALOG_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown")

@router.callback_query(F.data == "catalog_main")
async def cb_catalog_main(call: types.CallbackQuery):
    await call.message.edit_text(CATALOG_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown")
    await call.answer()

@router.callback_query(F.data == "catview_collections")
async def cb_catview_collections(call: types.CallbackQuery):
    await call.message.edit_text(COLLECTIONS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_usernames")
async def cb_catview_usernames(call: types.CallbackQuery):
    await call.message.edit_text(USERNAMES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_emails")
async def cb_catview_emails(call: types.CallbackQuery):
    await call.message.edit_text(EMAILS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_phones")
async def cb_catview_phones(call: types.CallbackQuery):
    await call.message.edit_text(PHONES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_frameworks")
async def cb_catview_frameworks(call: types.CallbackQuery):
    await call.message.edit_text(FRAMEWORKS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_devices")
async def cb_catview_devices(call: types.CallbackQuery):
    await call.message.edit_text(DEVICES_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catview_utils")
async def cb_catview_utils(call: types.CallbackQuery):
    await call.message.edit_text(UTILS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

@router.callback_query(F.data == "catalog_tg_bots")
async def cb_catalog_tg_bots(call: types.CallbackQuery):
    await call.message.edit_text(TG_BOTS_TEXT, reply_markup=get_catalog_main_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

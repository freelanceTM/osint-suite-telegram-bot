from aiogram import Router, types, F
from aiogram.filters import CommandStart, Command
from aiogram.fsm.context import FSMContext
from bot.keyboards.menus import get_main_menu_keyboard, get_cancel_keyboard

router = Router()

WELCOME_TEXT = """🛡 **OSINT Suite Bot — Единая платформа разведки**

Добро пожаловать в автоматизированный центр OSINT-анализа. Этот сервис объединяет передовые инструменты разведки по открытым источникам:

🔍 **Доступные модули:**
• **Username:** Поиск аккаунтов на 400+ платформах (`Sherlock`, `WhatsMyName`, `Fast Engine`)
• **Email:** Проверка регистраций в 120+ сервисах (`Holehe`, MX, SPF, Gravatar)
• **Domain & IP:** DNS-записи, crt.sh субдомены, GeoIP, HTTP Security (`theHarvester`, `Photon`)
• **Phone:** Определение страны, оператора связи, типа линии и прямые мессенджеры
• **Google:** Анализ Google ID, сервисов и отзывов (`GHunt Recon`)

👇 *Выберите категорию поиска в меню ниже или введите команду напрямую:*
"""

HELP_TEXT = """📖 **Справочник команд:**

• `/scan <цель>` — автоматическое определение типа (ник, email, домен, телефон)
• `/user <ник>` — быстрый поиск профилей по нику
• `/sherlock <ник>` — глубокий поиск по 400+ сайтам
• `/email <почта>` — поиск регистраций (Holehe + Gravatar)
• `/domain <домен>` — субдомены, DNS, IP и серверные заголовки
• `/phone <номер>` — оператор, геолокация и ссылки на мессенджеры
• `/google <email>` — поиск Google ID и отзывов

⚠️ _Использование инструментов должно строго соответствовать применимому законодательству._
"""

LINKS_TEXT = """📚 **Полезные коллекции и фреймворки OSINT:**

• [Awesome OSINT](https://github.com/jivoi/awesome-osint) — каталог из сотен утилит
• [OSINT Kit](https://github.com/rescenic/osint-kit) — коллекция для расследований
• [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) — база сигнатур аккаунтов
• [SpiderFoot](https://github.com/smicallef/spiderfoot) — автоматизация OSINT
• [Recon-ng](https://github.com/lanmaster53/recon-ng) — веб-фреймворк разведки
• [Maltego](https://www.maltego.com/) — визуализация связей и графов
"""

@router.message(CommandStart())
async def cmd_start(message: types.Message, state: FSMContext):
    await state.clear()
    await message.answer(WELCOME_TEXT, reply_markup=get_main_menu_keyboard(), parse_mode="Markdown")

@router.message(Command("help"))
async def cmd_help(message: types.Message):
    await message.answer(HELP_TEXT, parse_mode="Markdown")

@router.callback_query(F.data == "main_menu")
async def cb_main_menu(call: types.CallbackQuery, state: FSMContext):
    await state.clear()
    await call.message.edit_text(WELCOME_TEXT, reply_markup=get_main_menu_keyboard(), parse_mode="Markdown")
    await call.answer()

@router.callback_query(F.data == "help_menu")
async def cb_help_menu(call: types.CallbackQuery):
    await call.message.edit_text(HELP_TEXT, reply_markup=get_cancel_keyboard(), parse_mode="Markdown")
    await call.answer()

@router.callback_query(F.data == "osint_links")
async def cb_osint_links(call: types.CallbackQuery):
    await call.message.edit_text(LINKS_TEXT, reply_markup=get_cancel_keyboard(), parse_mode="Markdown", disable_web_page_preview=True)
    await call.answer()

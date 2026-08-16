import asyncio
import logging
import os
import sys
from dotenv import load_dotenv
from aiogram import Bot, Dispatcher
from aiogram.types import BotCommand
from bot.handlers import start, search, catalog

# Load environment variables
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("OSINT_Bot")

BOT_TOKEN = os.getenv("BOT_TOKEN", "YOUR_BOT_TOKEN_HERE")


async def set_main_menu(bot: Bot):
    commands = [
        BotCommand(command="start", description="Главное интерактивное меню"),
        BotCommand(command="catalog", description="Каталог 100+ OSINT-инструментов"),
        BotCommand(command="scan", description="Автопоиск (любой объект)"),
        BotCommand(command="user", description="Поиск по никнейму (Fast)"),
        BotCommand(command="sherlock", description="Глубокий поиск Sherlock (400+)"),
        BotCommand(command="email", description="Поиск по Email (Holehe)"),
        BotCommand(command="leak", description="Утечки, HIBP и EmailRep"),
        BotCommand(command="domain", description="Домен, DNS и субдомены"),
        BotCommand(command="shodan", description="IoT, Shodan и Censys"),
        BotCommand(command="phone", description="Интеллект по номеру телефона"),
        BotCommand(command="google", description="GHunt Google Recon"),
        BotCommand(command="help", description="Справка и список команд"),
    ]
    await bot.set_my_commands(commands)


async def main():
    if BOT_TOKEN == "YOUR_BOT_TOKEN_HERE" or not BOT_TOKEN:
        logger.error("❌ BOT_TOKEN не установлен! Пожалуйста, укажите токен в файле .env")
        print("\n[!] ОШИБКА: Пожалуйста, укажите ваш Telegram BOT_TOKEN в файле .env (или экспортируйте переменную окружения BOT_TOKEN).\n")
        return

    bot = Bot(token=BOT_TOKEN)
    dp = Dispatcher()

    # Include handler routers
    dp.include_router(start.router)
    dp.include_router(catalog.router)
    dp.include_router(search.router)

    await set_main_menu(bot)
    logger.info("🚀 OSINT Suite Telegram Bot v2.5 успешно запущен!")
    await dp.start_polling(bot)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Бот остановлен пользователем.")

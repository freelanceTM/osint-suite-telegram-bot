# 🛡 OSINT Suite Telegram Bot v2.5

Универсальная модульная платформа разведки по открытым источникам (OSINT), объединяющая топовые инструменты анализа профилей, почты, утечек, инфраструктуры, IoT-устройств, метаданных фото и телефонных номеров в единый Telegram-бот с интерактивным меню, каталогом 100+ инструментов и генерацией автономных HTML-досье.

---

## 🚀 Интегрированные модули и сервисы

### 1. 🔍 Поиск по никнейму (Usernames)
* **Sherlock** — глубокий поиск по 400+ платформам.
* **Maigret & Blackbird** — быстрый сбор профилей в соцсетях.
* **WhatsMyName** — база сигнатур аккаунтов.
* **Fast Async Engine** — встроенный асинхронный движок мгновенной проверки (2-4 сек).

### 2. 📧 Поиск по Email и Анализ Утечек
* **Holehe** — проверка регистраций на 120+ сервисах без уведомлений.
* **Have I Been Pwned (HIBP)** — проверка компрометации в базе 14+ млрд утечек.
* **EmailRep.io API** — скоринг репутации, подозрительности и спам-активности.
* **Epieos** — поиск привязок Google ID, Карт и альбомов.
* **IntelX, DeHashed, LeakPeek, LeakRadar** — базы данных утечек и стилер-логов (RedLine, Vidar).
* **Hunter.io** — корпоративные email-адреса домена.

### 3. 🌐 Инфраструктура, Сеть и IoT
* **crt.sh** — извлечение сотен субдоменов из Certificate Transparency logs.
* **Shodan, Censys, ZoomEye** — поиск открытых портов, веб-камер, промышленных систем и баннеров.
* **AbuseIPDB & Criminal IP** — скоринг репутации IP, детекция DDoS, спама, VPN/Proxy/Tor.
* **DNSDumpster** — топология DNS и подсетей.

### 4. 📷 Анализ Фото, EXIF и Поиск Лиц
* **ExifTool / Pillow Engine** — автоматическое извлечение метаданных при отправке фото боту:
  * Извлечение координат GPS и создание прямой ссылки на **Google Maps / OpenStreetMap**.
  * Определение модели камеры, объектива, программного обеспечения и даты съемки.
* **PimEyes & Yandex Visual Search** — прямые ссылки на AI-поиск похожих лиц в сети.

### 5. 📱 Телефонные номера и Связь
* **PhoneInfoga & libphonenumber** — определение оператора, региона, валидности, типа линии.
* **Truecaller** — поиск владельца.
* **Генерация прямых ссылок** — чаты WhatsApp, Telegram (`t.me/+...`), Viber.

### 6. 📚 Интерактивный Каталог Инструментов (`/catalog`)
Встроенный структурированный каталог по разделам:
* Сборники (OSINT Framework, Awesome OSINT, OSINT Kit, ary.osint, One-Liner, Bellingcat).
* Фреймворки (SpiderFoot, Recon-ng, theHarvester, Maltego, OpenOSINT).
* Telegram-боты и расследования (@xx3738373_bot, @UniversalSearchSmartBot, @LeakCheck1_bot, @Vbib_bot, OSINT-Angel).

---

## 📁 Структура проекта

```text
osint_bot/
├── bot/
│   ├── handlers/
│   │   ├── start.py          # /start, /help, главное меню
│   │   ├── catalog.py        # /catalog (интерактивный браузер 100+ инструментов)
│   │   └── search.py         # Поиск, FSM диалоги, прием фото EXIF, отправка отчетов
│   ├── keyboards/
│   │   └── menus.py          # Интерактивные inline-меню
│   ├── states.py             # FSM состояния поиска
│   └── main.py               # Точка входа aiogram 3.x
├── core/
│   ├── models.py             # Pydantic модели нормализации
│   ├── formatters.py         # Markdown для Telegram и HTML-досье
│   └── engine.py             # Диспетчер сканеров
├── modules/
│   ├── username_scanner.py   # Поиск ника (Fast Async + Sherlock)
│   ├── email_scanner.py      # Поиск почты (Holehe + Gravatar + DNS)
│   ├── leak_reputation_scanner.py # HIBP, EmailRep, IntelX, LeakRadar, Hunter
│   ├── domain_scanner.py     # crt.sh субдомены, DNS, GeoIP
│   ├── threat_infra_scanner.py   # Shodan, Censys, ZoomEye, AbuseIPDB
│   ├── phone_scanner.py      # Телефонный OSINT
│   ├── exif_scanner.py       # EXIF GPS метаданные и PimEyes
│   └── ghunt_scanner.py      # Google Recon
├── docker/
│   └── Dockerfile            # Контейнер со всеми утилитами
├── tests/
│   └── test_all_scanners.py  # Комплексный тест всех модулей
├── docker-compose.yml        # Развертывание в Docker
├── requirements.txt          # Зависимости Python
├── .env.example              # Шаблон конфигурации
└── README.md
```

---

## ⚡ Быстрый старт

1. **Клонируйте и перейдите в папку:**
   ```bash
   cd osint_bot
   ```

2. **Настройте `.env`:**
   ```bash
   cp .env.example .env
   # Вставьте токен от @BotFather в переменную BOT_TOKEN
   ```

3. **Запустите бота:**
   * **Напрямую:** `python3 bot/main.py`
   * **В Docker:** `docker compose up -d --build`

---

## 🎮 Команды бота

* `/start` — Главное интерактивное меню
* `/catalog` — Каталог 100+ инструментов, фреймворков и ботов
* `/scan <цель>` — Авто-определение типа цели и сканирование
* `/user <ник>` — Быстрый поиск по нику (30+ сайтов)
* `/sherlock <ник>` — Глубокий поиск Sherlock (400+ сайтов)
* `/email <почта>` — Проверка регистраций (Holehe)
* `/leak <почта>` — Проверка утечек и репутации (HIBP, EmailRep, IntelX)
* `/domain <домен>` — Субдомены crt.sh, DNS и GeoIP
* `/shodan <IP>` — IoT, открытые порты, Censys и AbuseIPDB
* `/phone <номер>` — Анализ телефонного номера и ссылки на мессенджеры
* `/google <email>` — GHunt Google Recon
* **Отправка фото:** Отправьте фотографию как файл, чтобы извлечь GPS и метаданные EXIF.

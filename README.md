# 🛡 OSINT Suite Telegram Bot v3.0

Модульный Telegram-бот для разведки по открытым источникам.

**Главный принцип этой версии: бот показывает только то, что реально проверил.**
Всё, что не подтверждено сетевым запросом, помечается как «ссылка для ручной
проверки» и **не попадает в счётчик находок**.

> **Что изменилось в v3.0.** Версия 2.5 заявляла «100+ инструментов», «400+ сайтов Sherlock»
> и «120+ сервисов Holehe». Аудит показал, что бот не запускался вообще (отсутствовал `Pillow`),
> интеграции Sherlock и holehe были нерабочими из-за неверных флагов CLI, три «сканера» не делали
> ни одного сетевого запроса, а быстрый поиск выдавал ложные срабатывания на несуществующих никах.
> Все эти пункты исправлены, а цифры в документации приведены в соответствие с кодом
> (см. [CHANGELOG.md](CHANGELOG.md)).

---

## ✅ Что делает бот на самом деле

### Автоматическая проверка (подтверждается запросом)

| Модуль | Что проверяется | Источников | Ключ нужен |
|---|---|---|---|
| **Username** | GitHub, GitLab, Reddit, HackerNews, Chess.com, Codeforces, Keybase, DockerHub, Dev.to, Telegram, Steam, SoundCloud, Pastebin, Habr | **14** | нет |
| **Username Deep** | Sherlock CLI (сотни сайтов, если установлен) | зависит от Sherlock | нет |
| **Email** | MX / SPF / DMARC, Gravatar, одноразовые домены, регистрации через holehe | ~125 | нет |
| **Domain** | DNS (A, AAAA, MX, TXT, NS, CNAME, SOA), субдомены crt.sh, GeoIP, заголовки безопасности | зависит от домена | нет |
| **IP / IoT** | Shodan InternetDB: открытые порты, CVE, хостнеймы | 1 | нет |
| **IP репутация** | AbuseIPDB | 1 | `ABUSEIPDB_API_KEY` |
| **Утечки** | EmailRep.io, Have I Been Pwned v3 | 2 | HIBP: `HIBP_API_KEY` |
| **Phone** | Оператор, регион, тип линии, форматы (offline, libphonenumber) | 3 | нет |
| **EXIF** | GPS-координаты, камера, ПО, дата съёмки | 5 групп | нет |

### 🔗 Ссылки для ручной проверки (НЕ находки)

Censys, ZoomEye, Criminal IP, DNSDumpster, IntelX, LeakRadar, Hunter.io, DeHashed,
Epieos, PimEyes, Yandex Images, Google Lens, а также SPA-сайты, где нельзя достоверно
определить существование профиля (Twitter/X, TikTok, Twitch, Pinterest, Spotify,
Replit, VK, Medium, Instagram, LinkedIn).

Бот выдаёт по ним ссылки и **честно пишет, что ничего не проверял**.

### ❌ Чего бот не делает

* **GHunt** — отключён (`ENABLE_GHUNT=0`). Требует cookies авторизованного Google-аккаунта,
  которые бот намеренно не хранит. Возвращает только ссылки для ручной проверки.
* **Maigret, Blackbird, theHarvester, SpiderFoot, Photon, PhoneInfoga, Truecaller, ExifTool** —
  не интегрированы. В v2.5 они упоминались в README, но кода не было.
* **Проверка аккаунтов в WhatsApp/Telegram/Viber по номеру** — генерируются только ссылки.

---

## 🚀 Быстрый старт

### Docker (рекомендуется)

```bash
git clone https://github.com/freelanceTM/osint-suite-telegram-bot.git
cd osint-suite-telegram-bot

cp .env.example .env
# Обязательно заполните: BOT_TOKEN, ADMIN_USER_IDS, REDIS_PASSWORD
nano .env

docker compose up -d --build
docker compose logs -f osint-bot
```

### Локально

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .                      # делает пакет импортируемым

cp .env.example .env && nano .env
alembic upgrade head                  # создать схему БД

python -m bot.main                    # или просто: osint-bot
```

> ⚠️ Команда `python3 bot/main.py` из README v2.5 **не работала никогда**
> (`ModuleNotFoundError: No module named 'bot'`). Используйте `python -m bot.main`.

### Опциональные движки

```bash
pip install sherlock-project==0.16.0 holehe==1.61
```

Без них бот работает, но честно предупреждает в отчёте: «Sherlock недоступен,
использован быстрый движок». `/status` показывает, что установлено.

---

## 🔐 Доступ и безопасность

**Бот закрыт по умолчанию (fail closed).** Без `ADMIN_USER_IDS` / `ALLOWED_USER_IDS`
он не пропустит никого — это осознанное решение: инструмент обрабатывает
персональные данные третьих лиц.

```bash
ADMIN_USER_IDS=123456789        # ваш ID от @userinfobot
ALLOWED_USER_IDS=987654321,555  # кому ещё разрешено
OPEN_ACCESS=0                   # 1 — публичный режим (на ваш риск)
```

Реализовано:

* **Проверка владельца отчёта** — скачать досье может только тот, кто его создал;
  идентификаторы — `uuid4`, перебор невозможен.
* **Защита от SSRF** — блокируются `localhost`, RFC1918, link-local (`169.254.169.254`),
  CGNAT, IPv4-mapped IPv6 и имена, резолвящиеся во внутренние адреса; редиректы
  проверяются на каждом переходе.
* **Rate limiting** — `RATE_LIMIT_PER_MINUTE` на пользователя + глобальный
  и пер-пользовательский лимит одновременных сканов.
* **HTML-экранирование** всего пользовательского ввода; ссылки только `http(s)`.
* **Аудит-лог** в JSON: кто, что и когда сканировал.
* **Контейнер**: non-root (`USER app`), `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges`, лимиты памяти/CPU/PID; Redis без публикации портов и с паролем.

---

## 🔒 Приватность (GDPR Art. 17 / 152-ФЗ)

| Данные | Хранение |
|---|---|
| Telegram ID, username | до запроса на удаление |
| История сканирований | до запроса на удаление |
| HTML-досье | `REPORT_TTL_SECONDS` (по умолчанию 1 час), затем автоудаление |

* `/privacy` — что именно хранится.
* `/delete_my_data` — необратимое удаление всех своих данных (БД + файлы).
* Фоновый janitor каждые 5 минут удаляет просроченные досье.

---

## 🎮 Команды

| Команда | Действие |
|---|---|
| `/start` | Главное меню |
| `/scan <цель>` | Автоопределение типа (ник, email, домен, IP, телефон, @telegram) |
| `/user <ник>` | Быстрый поиск — 14 источников |
| `/sherlock <ник>` | Глубокий поиск (если установлен Sherlock) |
| `/email <почта>` | DNS + Gravatar + регистрации (holehe) |
| `/leak <почта>` | EmailRep + HIBP |
| `/domain <домен>` | DNS, субдомены crt.sh, GeoIP, HTTP-заголовки |
| `/shodan <IP>` | Открытые порты и CVE |
| `/phone <номер>` | Оператор, регион, тип линии |
| `/google <email>` | Ссылки для ручной проверки |
| `/status` | Какие движки и ключи доступны |
| `/privacy`, `/delete_my_data` | Приватность и удаление данных |
| **Фото файлом** | EXIF: GPS, камера, дата |

> 📷 **Про EXIF:** Telegram вырезает метаданные при отправке изображения «как фото».
> Отправляйте **документом**, иначе GPS не будет — бот об этом предупредит.

---

## 📊 Как читать отчёт

| Значок | Статус | Значение |
|---|---|---|
| ✅ | `found` | Подтверждено запросом |
| ❎ | `not_found` | Источник ответил «нет» |
| 🟡 | `error` / `rate_limited` | Источник недоступен — **результат неизвестен** |
| 🔗 | `external_link` / `manual_check` | Ссылка, ничего не проверялось |

`Подтверждено: X из Y` — только `found` из числа реально опрошенных источников.

---

## 📁 Структура

```text
osint-suite-telegram-bot/
├── bot/
│   ├── handlers/{start,search,catalog}.py   # команды, FSM, приватность
│   ├── keyboards/menus.py
│   ├── middlewares.py                       # whitelist + throttling
│   ├── utils.py                             # безопасные обёртки aiogram
│   ├── healthcheck.py
│   └── main.py                              # точка входа
├── core/
│   ├── config.py        # все переменные окружения
│   ├── models.py        # Pydantic + семантика статусов
│   ├── engine.py        # реестр сканеров, детекция типа цели
│   ├── db.py            # SQLAlchemy: users / scans / results
│   ├── report_store.py  # владелец, TTL, права 0600
│   ├── netguard.py      # защита от SSRF
│   ├── http.py          # общий пул соединений, прокси
│   ├── cache.py         # Redis / in-memory TTL-кэш
│   ├── dns_utils.py     # общий DNS-слой
│   ├── formatters.py    # Telegram HTML + HTML-досье
│   └── logging_conf.py  # логи + аудит
├── modules/             # base.py + 8 сканеров
├── alembic/             # миграции схемы
├── tests/               # 90 тестов (87 работают офлайн)
└── .github/workflows/ci.yml
```

---

## 🧪 Разработка

```bash
pip install -r requirements-dev.txt

pytest                    # 87 тестов, без интернета
pytest -m ""              # + 3 теста, требующие сеть
ruff check . && ruff format --check .
mypy core modules bot
pip-audit -r requirements.txt
```

CI (GitHub Actions) на Python 3.11/3.12/3.13: ruff, mypy, pytest, pip-audit,
сборка образа, проверка non-root и отсутствия `.env` в образе.

---

## ⚠️ Ограничения (честно)

1. **Быстрый поиск — 14 источников, не «400+»**. Остальные популярные сайты
   нельзя проверить достоверно без API-ключей или обхода анти-бота.
2. **Время ~2–8 с**, а не «2–4 с»: зависит от отклика внешних API.
3. **Без ключей** HIBP и AbuseIPDB не проверяются — отчёт прямо это сообщает.
4. **holehe/Sherlock** — сторонние CLI, их формат вывода может измениться;
   бот проверяет код возврата и предупреждает, а не молчит.
5. **SQLite по умолчанию** — для одного инстанса. Для нескольких реплик
   используйте Postgres (`DATABASE_URL`) и Redis (`REDIS_URL`).
6. **Rate limits внешних API** (GitHub — 60 req/h без токена, crt.sh, ip-api — 45 req/min)
   — при интенсивном использовании настройте `PROXY_URL` или ключи.

---

## ⚖️ Юридическое

Инструмент предназначен для легального OSINT: расследования безопасности,
проверка собственного цифрового следа, red team с письменным разрешением.

Вы несёте ответственность за законность своих запросов. Сбор данных о третьих
лицах регулируется GDPR, 152-ФЗ и местным законодательством. Авторы не несут
ответственности за неправомерное использование.

## Лицензия

MIT

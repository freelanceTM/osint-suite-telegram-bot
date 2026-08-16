# Changelog

## [3.0.0] — 2026-08-16

Ответ на критический аудит v2.5. Версия проекта была указана в трёх местах
по-разному (README «v2.5», `main.py` «v2.5», футер отчёта «v2.0») — теперь
единственный источник истины: `pyproject.toml` → `3.0.0`.

### Фаза 0 — проект не запускался

* Добавлен `Pillow` в `requirements.txt` — без него падал импорт
  `modules/exif_scanner.py` ещё до старта бота.
* Проект стал настоящим пакетом (`__init__.py`, `pyproject.toml`), появилась
  точка входа `osint-bot` и рабочая команда `python -m bot.main`.
  Команда `python3 bot/main.py` из старого README не работала никогда.
* Все зависимости зафиксированы (`==`) вместо `>=`, из-за которого и «уехали»
  CLI-контракты Sherlock и holehe.

### Фаза 1 — безопасность

| ID | Severity | Исправление |
|---|---|---|
| S1 | Critical | Проверка владельца при выдаче HTML-досье (был IDOR) |
| S2 | Critical | `scan_id` → `uuid4`, атомарная запись (была коллизия по секундам) |
| S3 | High | Защита от SSRF: RFC1918/loopback/link-local/CGNAT + проверка редиректов |
| S4 | High | `.dockerignore` — `.env` больше не попадает в образ |
| S5 | High | Redis без публикации портов, с `requirepass` |
| S6 | High | Whitelist пользователей (fail closed) + throttling + семафоры |
| S7 | Medium | `USER app`, `read_only`, `cap_drop: [ALL]`, `no-new-privileges` |
| S8 | Medium | `create_subprocess_exec` вместо `shell=True` |
| S9 | Medium | Права `0600`, TTL-очистка отчётов фоновым janitor |
| S10 | Medium | Telegram-вывод переведён на HTML с экранированием |
| S11 | Low-Med | `https://` для ip-api.com |
| S12 | Medium | ~12 немых `except: pass` → логирование + `ERROR`/`RATE_LIMITED` в отчёте |
| S13 | Low | Ссылки только `http(s)`; `javascript:`/`data:`/`tg:` не рендерятся |
| S14 | Low-Med | Лимит размера файла + `Image.MAX_IMAGE_PIXELS` |
| S15 | Medium | Структурированный JSON аудит-лог каждого скана |

Дополнительно: обновлены `aiohttp` (3.14.3), `Pillow` (12.3.0) и `python-dotenv`
(1.2.2) — `pip-audit` находил 59 уязвимостей, стало 0.

### Фаза 2 — честность функций

* **Sherlock**: `--json` (это флаг ВХОДНОГО файла) заменён на `--output`;
  проверяются код возврата и stderr; при фолбэке пользователь получает явное
  предупреждение, а не молча подменённый модуль.
* **holehe**: запуск в изолированном `cwd` и чтение `<email>.csv` оттуда
  (`-C` не принимает путь); парсинг по именам колонок — старый код читал
  `parts[3]` (`frequent_rate_limit`) вместо `exists`. Учтено, что holehe
  завершается с кодом 1 даже при успехе.
* **leak/infra/ghunt**: вместо шести f-строк со статусом `FOUND` —
  реальные запросы к EmailRep, HIBP v3, Shodan InternetDB, AbuseIPDB;
  остальное помечено `EXTERNAL_LINK`/`MANUAL_CHECK` и исключено из `total_found`.
* **Fast Engine**: убраны наивные проверки `status_200` для SPA-сайтов.
  Ложные срабатывания на несуществующем нике: **было 5 → стало 0**.
  Каждый источник имеет явную стратегию детекции; 429 больше не выглядит как
  «не найдено». Валидация ника вместо разрушающей «очистки»
  (`иван` больше не превращается в пустую строку).
* **EXIF**: предупреждение о том, что Telegram вырезает EXIF из сжатых фото;
  ссылки на PimEyes/Yandex/Google не считаются находками.
* **GHunt**: отключён по умолчанию с объяснением причины; исправлена
  логическая ошибка `and` вместо `or` в валидации email.
* Убраны захардкоженные `total_scanned = 125/400/8/7/6` — счётчики считаются по факту.

### Фаза 3 — архитектура и БД

* SQLAlchemy + Alembic: `users`, `scans`, `results`, индексы
  `(user_id, created_at)` и идемпотентности; проверены `upgrade`/`downgrade`.
* Идемпотентность по `(user_id, target, type)` в настраиваемом окне.
* Redis реально используется: `RedisStorage` для FSM + кэш DNS/crt.sh.
* `BaseScanner` (ABC) и реестр `SCANNERS` вместо лестницы `if/elif`.
* `detect_target_type` исправлен: `8.8.8.8` → IP (был DOMAIN),
  `john.doe` → USERNAME (был DOMAIN), поддержаны `TargetType.IP` и `TELEGRAM`.
* Генерация HTML вынесена из движка; путь к файлу — в одном месте.
* Устранено дублирование DNS-логики; общий `aiohttp`-пул и единый User-Agent.
* `asyncio.gather` для независимых GeoIP-запросов.
* Хендлеры `F.photo`/`F.document` привязаны к FSM-состоянию.
* mypy выявил незащищённые `Optional` в aiogram (`from_user`, `InaccessibleMessage`) —
  добавлены безопасные обёртки в `bot/utils.py`.

### Фаза 4 — тесты и DevOps

* `tests/test_all_scanners.py` (демо-скрипт, печатавший «ВСЕ МОДУЛИ РАБОТАЮТ
  ИСПРАВНО» безусловно) заменён на **90 тестов pytest**, 87 из них работают
  полностью офлайн. Покрыты: IDOR, коллизии id, SSRF, XSS/экранирование,
  false positives, Sherlock, holehe, `detect_target_type`, throttling,
  идемпотентность, удаление данных.
* Собственный HTTP-мок (`tests/http_mock.py`): `aioresponses` несовместим
  с aiohttp ≥ 3.14, а откатывать security-фикс ради тест-хелпера нельзя.
* CI: ruff, mypy, pytest, pip-audit, сборка образа + проверки non-root
  и отсутствия `.env` в образе; Python 3.11/3.12/3.13.
* Dockerfile: multi-stage, `build-essential`/`libssl-dev` только в builder-слое.
* compose: убран устаревший `version:`, добавлены `mem_limit`, `cpus`,
  `pids_limit`, ротация логов.
* `LOG_LEVEL`, `REDIS_URL`, `PROXY_URL` теперь действительно читаются
  (проверено: все 29 переменных `.env.example` используются кодом).
* `/delete_my_data`, `/privacy`, retention-политика.

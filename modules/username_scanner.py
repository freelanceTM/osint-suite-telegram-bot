"""Username OSINT.

Audit fixes (Phase 2.1 and 2.4):
  * The "Fast Async Engine" used naive `status_200` checks against SPA sites
    (Twitch/TikTok/Pinterest/Spotify/Replit/Twitter/VK/Medium), which return
    HTTP 200 for non-existent profiles. Verified false positives: the nick
    `zzqx9v7kkq3nonexistentuser1234` produced 5 "found" profiles.
    => Every site now declares an explicit detection strategy:
       - `api_json`     : documented JSON API, presence/absence is authoritative
       - `status`       : status code check on an endpoint proven to 404
       - `absence_text` : HTML page + required "not found" marker string
    Sites that cannot be checked reliably are NOT probed; they are emitted as
    EXTERNAL_LINK pivots instead of fake hits.
  * `--json` (an INPUT flag in Sherlock >= 0.15) is replaced with `--output`,
    return codes and stderr are inspected, and a fallback is announced to the
    user instead of silently renaming the module.
  * `clean_username()` destroyed non-ASCII nicknames ("иван" -> ""); input is
    now validated, not mangled.
  * `total_scanned` reflects sites actually probed (was hardcoded 400).
  * Bare `except: pass` replaced with logging + ERROR/RATE_LIMITED records.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import time
from typing import Any

import aiohttp

from core.config import get_settings
from core.http import get_session, request_kwargs
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner

logger = get_logger(__name__)

USERNAME_RE = re.compile(r"^[\w.\-]{1,64}$", re.UNICODE)

# --- Site catalogue -----------------------------------------------------------
# Only checks with a deterministic negative signal are probed.
VERIFIED_SITES: list[dict[str, Any]] = [
    {
        "name": "GitHub",
        "cat": "Dev / Code",
        "url": "https://github.com/{u}",
        "check": "https://api.github.com/users/{u}",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
        "extract": ("name", "public_repos", "created_at"),
    },
    {
        "name": "GitLab",
        "cat": "Dev / Code",
        "url": "https://gitlab.com/{u}",
        "check": "https://gitlab.com/api/v4/users?username={u}",
        "method": "api_list_nonempty",
    },
    {
        "name": "Reddit",
        "cat": "Social",
        "url": "https://www.reddit.com/user/{u}",
        "check": "https://www.reddit.com/user/{u}/about.json",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
        "json_absent_keys": ("error",),
    },
    {
        "name": "HackerNews",
        "cat": "IT / News",
        "url": "https://news.ycombinator.com/user?id={u}",
        "check": "https://hacker-news.firebaseio.com/v0/user/{u}.json",
        "method": "api_json_not_null",
    },
    {
        "name": "Chess.com",
        "cat": "Gaming",
        "url": "https://www.chess.com/member/{u}",
        "check": "https://api.chess.com/pub/player/{u}",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
    },
    {
        "name": "Codeforces",
        "cat": "Competitive Coding",
        "url": "https://codeforces.com/profile/{u}",
        "check": "https://codeforces.com/api/user.info?handles={u}",
        "method": "api_json_status_ok",
    },
    {
        "name": "Keybase",
        "cat": "Crypto / Identity",
        "url": "https://keybase.io/{u}",
        "check": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}",
        "method": "api_keybase",
    },
    {
        "name": "DockerHub",
        "cat": "Dev / Code",
        "url": "https://hub.docker.com/u/{u}",
        "check": "https://hub.docker.com/v2/users/{u}/",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
    },
    {
        "name": "Dev.to",
        "cat": "Dev / Code",
        "url": "https://dev.to/{u}",
        "check": "https://dev.to/api/users/by_username?url={u}",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
    },
    {
        "name": "Telegram",
        "cat": "Messenger",
        "url": "https://t.me/{u}",
        "check": "https://t.me/{u}",
        "method": "absence_text",
        # t.me always returns 200; a non-existent handle renders this exact string.
        "absent_markers": ("If you have <strong>Telegram</strong>, you can contact",),
        "present_markers": ("tgme_page_title", "tgme_page_photo"),
    },
    {
        "name": "Steam",
        "cat": "Gaming",
        "url": "https://steamcommunity.com/id/{u}",
        "check": "https://steamcommunity.com/id/{u}/?xml=1",
        "method": "absence_text",
        "absent_markers": ("The specified profile could not be found",),
        "present_markers": ("<steamID>",),
    },
    {
        "name": "SoundCloud",
        "cat": "Music",
        "url": "https://soundcloud.com/{u}",
        "check": "https://soundcloud.com/{u}",
        "method": "status",
        "found_status": 200,
        "absent_status": 404,
    },
    {
        "name": "Pastebin",
        "cat": "Paste / Code",
        "url": "https://pastebin.com/u/{u}",
        "check": "https://pastebin.com/u/{u}",
        "method": "absence_text",
        "absent_markers": ("Not Found (#404)", "This user does not exist"),
        "present_markers": ("Public Pastes",),
    },
    {
        "name": "Habr",
        "cat": "IT / Tech (RU)",
        "url": "https://habr.com/ru/users/{u}/",
        "check": "https://habr.com/kek/v2/publication/user/{u}/card",
        "method": "api_json",
        "found_status": 200,
        "absent_status": 404,
    },
]

# Reliable negative detection is not available (SPA / anti-bot / login walls).
# The audit's core complaint: these produced the false positives. They are now
# pivot links, never "found".
PIVOT_SITES: list[dict[str, str]] = [
    {
        "name": "Twitter / X",
        "cat": "Social",
        "url": "https://x.com/{u}",
        "why": "anti-bot, отдаёт 200 на любой профиль",
    },
    {
        "name": "TikTok",
        "cat": "Video",
        "url": "https://www.tiktok.com/@{u}",
        "why": "SPA, 200 на несуществующий аккаунт",
    },
    {"name": "Twitch", "cat": "Streaming", "url": "https://www.twitch.tv/{u}", "why": "SPA, требуется GQL-токен"},
    {"name": "Pinterest", "cat": "Social", "url": "https://www.pinterest.com/{u}/", "why": "SPA, 200 на 404"},
    {"name": "Spotify", "cat": "Music", "url": "https://open.spotify.com/user/{u}", "why": "нужен OAuth"},
    {"name": "Replit", "cat": "Dev / Cloud", "url": "https://replit.com/@{u}", "why": "SPA, 200 на 404"},
    {"name": "VKontakte", "cat": "Social (RU)", "url": "https://vk.com/{u}", "why": "нужен API-токен"},
    {"name": "Medium", "cat": "Blogging", "url": "https://medium.com/@{u}", "why": "редиректы, 200 на 404"},
    {"name": "Instagram", "cat": "Social", "url": "https://www.instagram.com/{u}/", "why": "требуется авторизация"},
    {"name": "LinkedIn", "cat": "Professional", "url": "https://www.linkedin.com/in/{u}", "why": "жёсткий анти-бот"},
]


class UsernameScanner(BaseScanner):
    name = "Username Scanner"
    target_type = TargetType.USERNAME

    # --- validation ---------------------------------------------------------
    @staticmethod
    def validate_username(username: str) -> str:
        """Validate instead of silently mangling (audit: 'иван' -> '' -> scanning root URLs)."""
        candidate = (username or "").strip().lstrip("@")
        if not candidate:
            raise ValueError("Пустой никнейм")
        if len(candidate) > 64:
            raise ValueError("Никнейм длиннее 64 символов")
        if not USERNAME_RE.match(candidate):
            raise ValueError(
                "Никнейм может содержать только буквы, цифры, точку, дефис и подчёркивание "
                "(пробелы и спецсимволы недопустимы)"
            )
        return candidate

    # --- fast engine --------------------------------------------------------
    async def scan_fast(self, username: str, owner_id: int | None = None) -> ScanReport:
        cleaned = self.validate_username(username)
        started = time.time()
        report = self.new_report(
            cleaned, owner_id, module_name=f"Fast Async Engine ({len(VERIFIED_SITES)} проверяемых источников)"
        )

        semaphore = asyncio.Semaphore(10)
        session = await get_session()

        async def probe(site: dict[str, Any]) -> None:
            async with semaphore:
                await self._probe_site(session, site, cleaned, report)

        await asyncio.gather(*(probe(site) for site in VERIFIED_SITES), return_exceptions=True)

        report.total_scanned = len(VERIFIED_SITES)

        for pivot in PIVOT_SITES:
            report.add_record(
                ScanRecord(
                    source=pivot["name"],
                    category=pivot["cat"],
                    url=pivot["url"].format(u=cleaned),
                    status=RecordStatus.EXTERNAL_LINK,
                    title=f"Проверить вручную — {pivot['why']}",
                    details={"reason": pivot["why"]},
                )
            )

        report.metadata["verified_sources"] = len(VERIFIED_SITES)
        report.metadata["pivot_links"] = len(PIVOT_SITES)
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

    async def _probe_site(
        self, session: aiohttp.ClientSession, site: dict[str, Any], username: str, report: ScanReport
    ) -> None:
        check_url = site["check"].format(u=username)
        profile_url = site["url"].format(u=username)
        started = time.time()
        settings = get_settings()

        try:
            kwargs = request_kwargs(
                allow_redirects=site.get("method") != "status",
                timeout=aiohttp.ClientTimeout(total=settings.http_timeout),
            )
            async with session.get(check_url, **kwargs) as resp:
                elapsed_ms = round((time.time() - started) * 1000, 1)
                status = resp.status
                body = await resp.text(errors="ignore")

                if status == 429:
                    report.add_record(
                        ScanRecord(
                            source=site["name"],
                            category=site["cat"],
                            url=profile_url,
                            status=RecordStatus.RATE_LIMITED,
                            title="Источник ограничил частоту запросов (HTTP 429) — результат неизвестен",
                            http_status=status,
                        )
                    )
                    return

                verdict, details = self._evaluate(site, status, body)

                if verdict is True:
                    report.add_record(
                        ScanRecord(
                            source=site["name"],
                            category=site["cat"],
                            url=profile_url,
                            status=RecordStatus.FOUND,
                            title=f"Профиль подтверждён ({site['method']})",
                            http_status=status,
                            response_time_ms=elapsed_ms,
                            confidence="high",
                            details=details,
                        )
                    )
                elif verdict is None:
                    report.add_record(
                        ScanRecord(
                            source=site["name"],
                            category=site["cat"],
                            url=profile_url,
                            status=RecordStatus.ERROR,
                            title=f"Неоднозначный ответ источника (HTTP {status}) — требуется ручная проверка",
                            http_status=status,
                        )
                    )
        except TimeoutError:
            logger.info("Timeout while probing %s for %s", site["name"], username)
            report.add_record(
                ScanRecord(
                    source=site["name"],
                    category=site["cat"],
                    url=profile_url,
                    status=RecordStatus.ERROR,
                    title="Таймаут запроса — результат неизвестен",
                )
            )
        except aiohttp.ClientError as exc:
            logger.info("Network error probing %s: %s", site["name"], exc)
            report.add_record(
                ScanRecord(
                    source=site["name"],
                    category=site["cat"],
                    url=profile_url,
                    status=RecordStatus.ERROR,
                    title=f"Сетевая ошибка: {type(exc).__name__}",
                )
            )

    @staticmethod
    def _evaluate(site: dict[str, Any], status: int, body: str) -> tuple[bool | None, dict[str, Any]]:
        """Return (True found / False absent / None inconclusive, details)."""
        method = site["method"]
        details: dict[str, Any] = {}

        if method in {"api_json", "status"}:
            if status == site.get("found_status", 200):
                if method == "api_json" and site.get("json_absent_keys"):
                    try:
                        data = json.loads(body)
                        if isinstance(data, dict) and any(k in data for k in site["json_absent_keys"]):
                            return False, details
                    except json.JSONDecodeError:
                        return None, details
                if method == "api_json" and site.get("extract"):
                    try:
                        data = json.loads(body)
                        if isinstance(data, dict):
                            details = {k: data.get(k) for k in site["extract"] if data.get(k) is not None}
                    except json.JSONDecodeError:
                        pass
                return True, details
            if status == site.get("absent_status", 404):
                return False, details
            return None, details

        if method == "api_list_nonempty":
            if status != 200:
                return None if status != 404 else False, details
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                return None, details
            if isinstance(data, list) and data:
                details = {"name": data[0].get("name"), "id": data[0].get("id")}
                return True, details
            return False, details

        if method == "api_json_not_null":
            if status != 200:
                return None, details
            stripped = body.strip()
            if stripped in {"", "null"}:
                return False, details
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError:
                return None, details
            if data:
                if isinstance(data, dict):
                    details = {"karma": data.get("karma"), "created": data.get("created")}
                return True, details
            return False, details

        if method == "api_json_status_ok":
            if status == 400:
                return False, details
            if status != 200:
                return None, details
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                return None, details
            if data.get("status") == "OK" and data.get("result"):
                first = data["result"][0]
                details = {"rating": first.get("rating"), "rank": first.get("rank")}
                return True, details
            return False, details

        if method == "api_keybase":
            if status != 200:
                return None, details
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                return None, details
            them = data.get("them") or []
            if data.get("status", {}).get("code") == 0 and them and them[0]:
                return True, details
            return False, details

        if method == "absence_text":
            if status == 404:
                return False, details
            if status != 200:
                return None, details
            for marker in site.get("absent_markers", ()):
                if marker in body:
                    return False, details
            present = site.get("present_markers", ())
            if present and not any(marker in body for marker in present):
                return False, details
            return True, details

        return None, details

    # --- sherlock -----------------------------------------------------------
    @staticmethod
    def sherlock_available() -> bool:
        return shutil.which("sherlock") is not None

    async def scan_sherlock(self, username: str, owner_id: int | None = None) -> ScanReport:
        cleaned = self.validate_username(username)
        settings = get_settings()
        started = time.time()
        report = self.new_report(cleaned, owner_id, module_name="Sherlock Deep Scan")

        if not settings.enable_sherlock or not self.sherlock_available():
            logger.warning("Sherlock is not installed/enabled; degrading to fast engine")
            fallback = await self.scan_fast(cleaned, owner_id)
            fallback.add_warning(
                "Sherlock недоступен (не установлен или отключён). Использован быстрый движок — "
                f"{len(VERIFIED_SITES)} проверяемых источников вместо каталога Sherlock."
            )
            fallback.module_name = "Fast Async Engine (fallback вместо Sherlock)"
            return fallback

        workdir = tempfile.mkdtemp(prefix="sherlock-")
        out_path = os.path.join(workdir, f"{cleaned}.txt")
        try:
            # `--output` writes results; `--json` is an INPUT file in Sherlock >= 0.15.
            cmd = [
                "sherlock",
                cleaned,
                "--output",
                out_path,
                "--timeout",
                "5",
                "--print-found",
                "--no-color",
            ]
            proc = await asyncio.create_subprocess_exec(  # no shell => no injection class
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=workdir,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=settings.sherlock_timeout)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                report.error_message = f"Таймаут Sherlock ({settings.sherlock_timeout} с)"
                report.add_warning("Sherlock не завершился вовремя — результаты неполные.")
                report.execution_time_seconds = round(time.time() - started, 2)
                return report

            stderr_text = stderr_b.decode("utf-8", errors="ignore").strip()
            if proc.returncode != 0:
                logger.error("Sherlock exited with %s: %s", proc.returncode, stderr_text[:500])
                fallback = await self.scan_fast(cleaned, owner_id)
                fallback.add_warning(
                    f"Sherlock завершился с ошибкой (код {proc.returncode}). Использован быстрый движок — охват меньше."
                )
                fallback.module_name = "Fast Async Engine (fallback вместо Sherlock)"
                return fallback

            urls = self._parse_sherlock_output(out_path, stdout_b.decode("utf-8", errors="ignore"))
            if not urls:
                fallback = await self.scan_fast(cleaned, owner_id)
                fallback.add_warning(
                    "Sherlock не вернул результатов (возможно, изменился формат вывода). Использован быстрый движок."
                )
                fallback.module_name = "Fast Async Engine (fallback вместо Sherlock)"
                return fallback

            for site_name, url in urls:
                report.add_record(
                    ScanRecord(
                        source=site_name,
                        category="Web / Social (Sherlock)",
                        url=url,
                        status=RecordStatus.FOUND,
                        title="Найдено Sherlock",
                        confidence="high",
                    )
                )
            report.total_scanned = len(urls)
            report.metadata["engine"] = "sherlock-cli"
            if stderr_text:
                report.metadata["stderr_tail"] = stderr_text[-300:]

        except FileNotFoundError:
            fallback = await self.scan_fast(cleaned, owner_id)
            fallback.add_warning("Sherlock не найден в PATH. Использован быстрый движок.")
            fallback.module_name = "Fast Async Engine (fallback вместо Sherlock)"
            return fallback
        except OSError as exc:
            logger.exception("Sherlock launch failed")
            report.error_message = f"Ошибка запуска Sherlock: {exc}"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        report.execution_time_seconds = round(time.time() - started, 2)
        return report

    @staticmethod
    def _parse_sherlock_output(out_path: str, stdout_text: str) -> list[tuple[str, str]]:
        """Sherlock writes '[+] Site: URL' lines to the txt file and stdout."""
        pattern = re.compile(r"^\s*\[\+\]\s*([^:]+):\s*(https?://\S+)\s*$", re.MULTILINE)
        text = ""
        if os.path.exists(out_path):
            try:
                with open(out_path, encoding="utf-8", errors="ignore") as handle:
                    text = handle.read()
            except OSError as exc:
                logger.warning("Cannot read Sherlock output %s: %s", out_path, exc)
        combined = f"{text}\n{stdout_text}"
        seen: dict[str, str] = {}
        for match in pattern.finditer(combined):
            site, url = match.group(1).strip(), match.group(2).strip()
            seen.setdefault(site, url)
        # Plain URL-only lines (older/newer formats)
        if not seen:
            for line in combined.splitlines():
                line = line.strip()
                if line.startswith("http"):
                    host = re.sub(r"^https?://(www\.)?", "", line).split("/")[0]
                    seen.setdefault(host, line)
        return sorted(seen.items())

    # --- BaseScanner --------------------------------------------------------
    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        if mode == "sherlock":
            return await self.scan_sherlock(target, owner_id)
        return await self.scan_fast(target, owner_id)

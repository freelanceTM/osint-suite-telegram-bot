"""Breach & reputation.

Audit fix (Phase 2.3): this module used to emit six f-string URLs marked
`status=FOUND`, so the bot reported "Найдено: 6 из 8" for ANY address without a
single network request — including addresses that do not exist.

Now:
  * EmailRep.io and HIBP (API v3, only when HIBP_API_KEY is set) are really
    queried and produce FOUND/NOT_FOUND/RATE_LIMITED.
  * Everything else is EXTERNAL_LINK / MANUAL_CHECK and is excluded from
    `total_found` by construction (see core.models.VERIFIED_STATUSES).
  * `total_scanned` counts only sources actually queried.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import aiohttp

from core.config import get_settings
from core.http import get_session, request_kwargs
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner

logger = get_logger(__name__)


class LeakReputationScanner(BaseScanner):
    name = "Breach & Reputation"
    target_type = TargetType.LEAK_REPUTATION

    # --- EmailRep -----------------------------------------------------------
    @classmethod
    async def query_emailrep(cls, email: str, report: ScanReport) -> bool:
        session = await get_session()
        url = f"https://emailrep.io/{quote(email)}"
        try:
            async with session.get(
                url,
                **request_kwargs(
                    timeout=aiohttp.ClientTimeout(total=8.0),
                    headers={"Accept": "application/json", "User-Agent": "OSINT-Suite-Bot/3.0"},
                ),
            ) as resp:
                if resp.status == 429:
                    report.add_record(
                        ScanRecord(
                            source="EmailRep.io",
                            category="Threat Intelligence",
                            status=RecordStatus.RATE_LIMITED,
                            title="Лимит бесплатного тарифа исчерпан — репутация не проверена",
                        )
                    )
                    return True
                if resp.status == 404:
                    report.add_record(
                        ScanRecord(
                            source="EmailRep.io",
                            category="Threat Intelligence",
                            status=RecordStatus.NOT_FOUND,
                            title="Данных о репутации нет",
                        )
                    )
                    return True
                if resp.status != 200:
                    report.add_record(
                        ScanRecord(
                            source="EmailRep.io",
                            category="Threat Intelligence",
                            status=RecordStatus.ERROR,
                            title=f"HTTP {resp.status} — проверка не выполнена",
                        )
                    )
                    return True
                data = await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("EmailRep failed for %s: %s", email, exc)
            report.add_record(
                ScanRecord(
                    source="EmailRep.io",
                    category="Threat Intelligence",
                    status=RecordStatus.ERROR,
                    title=f"Недоступен: {type(exc).__name__}",
                )
            )
            return True

        details = data.get("details", {}) or {}
        leaked = bool(details.get("credentials_leaked")) or bool(details.get("data_breach"))
        report.add_record(
            ScanRecord(
                source="EmailRep.io",
                category="Threat Intelligence",
                url="https://emailrep.io",
                status=RecordStatus.FOUND if leaked else RecordStatus.NOT_FOUND,
                title=(
                    f"Репутация: {str(data.get('reputation', 'unknown')).upper()} | "
                    f"Утечки: {'да' if leaked else 'не отмечены'}"
                ),
                confidence="high",
                details={
                    "reputation": data.get("reputation"),
                    "suspicious": data.get("suspicious"),
                    "credentials_leaked": details.get("credentials_leaked"),
                    "data_breach": details.get("data_breach"),
                    "first_seen": details.get("first_seen"),
                    "last_seen": details.get("last_seen"),
                    "spam": details.get("spam"),
                },
            )
        )
        return True

    # --- HIBP v3 ------------------------------------------------------------
    @classmethod
    async def query_hibp(cls, email: str, report: ScanReport) -> bool:
        """Only runs with an API key: HIBP v3 requires one (no anonymous access)."""
        settings = get_settings()
        if not settings.hibp_api_key:
            report.add_record(
                ScanRecord(
                    source="Have I Been Pwned",
                    category="Breach Database",
                    url=f"https://haveibeenpwned.com/unifiedsearch/{quote(email)}",
                    status=RecordStatus.MANUAL_CHECK,
                    title="HIBP API-ключ не настроен (HIBP_API_KEY) — автоматическая проверка невозможна",
                    details={"docs": "https://haveibeenpwned.com/API/Key"},
                )
            )
            return False

        session = await get_session()
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false"
        headers = {"hibp-api-key": settings.hibp_api_key, "User-Agent": "OSINT-Suite-Bot/3.0"}
        try:
            async with session.get(
                url, **request_kwargs(timeout=aiohttp.ClientTimeout(total=10.0), headers=headers)
            ) as resp:
                if resp.status == 404:
                    report.add_record(
                        ScanRecord(
                            source="Have I Been Pwned",
                            category="Breach Database",
                            status=RecordStatus.NOT_FOUND,
                            title="В известных утечках HIBP адрес не найден",
                            confidence="high",
                        )
                    )
                    return True
                if resp.status in {429, 503}:
                    report.add_record(
                        ScanRecord(
                            source="Have I Been Pwned",
                            category="Breach Database",
                            status=RecordStatus.RATE_LIMITED,
                            title=f"HIBP ограничил запросы (HTTP {resp.status})",
                        )
                    )
                    return True
                if resp.status == 401:
                    report.add_record(
                        ScanRecord(
                            source="Have I Been Pwned",
                            category="Breach Database",
                            status=RecordStatus.ERROR,
                            title="HIBP отклонил API-ключ (401)",
                        )
                    )
                    return True
                if resp.status != 200:
                    report.add_record(
                        ScanRecord(
                            source="Have I Been Pwned",
                            category="Breach Database",
                            status=RecordStatus.ERROR,
                            title=f"HIBP вернул HTTP {resp.status}",
                        )
                    )
                    return True
                breaches = await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("HIBP failed: %s", exc)
            report.add_record(
                ScanRecord(
                    source="Have I Been Pwned",
                    category="Breach Database",
                    status=RecordStatus.ERROR,
                    title=f"HIBP недоступен: {type(exc).__name__}",
                )
            )
            return True

        for breach in breaches or []:
            report.add_record(
                ScanRecord(
                    source=f"HIBP: {breach.get('Name', 'unknown')}",
                    category="Breach Database",
                    url=f"https://haveibeenpwned.com/PwnedWebsites#{breach.get('Name', '')}",
                    status=RecordStatus.FOUND,
                    title=f"Утечка {breach.get('Title')} ({breach.get('BreachDate')}) — {breach.get('PwnCount')} записей",
                    confidence="high",
                    details={
                        "domain": breach.get("Domain"),
                        "data_classes": breach.get("DataClasses"),
                        "verified": breach.get("IsVerified"),
                    },
                )
            )
        return True

    # --- main ---------------------------------------------------------------
    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        email = (target or "").strip().lower()
        started = time.time()
        report = self.new_report(email, owner_id, module_name="Breach & Reputation (EmailRep + HIBP)")

        if "@" not in email or "." not in email.split("@")[-1]:
            report.error_message = "Укажите корректный email-адрес."
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        domain = email.split("@")[-1]
        probed = 0

        if await self.query_emailrep(email, report):
            probed += 1
        if await self.query_hibp(email, report):
            probed += 1

        # --- Pivot links: NOT counted as findings (audit Phase 2.3) ----------
        pivots: list[dict[str, str]] = [
            {
                "source": "Epieos",
                "category": "Identity Recon",
                "url": f"https://tools.epieos.com/?q={quote(email)}",
                "title": "Ручная проверка: привязки Google/Calendar/Maps",
            },
            {
                "source": "Intelligence X",
                "category": "Breach & Darknet Search",
                "url": f"https://intelx.io/?s={quote(email)}",
                "title": "Ручная проверка: пасты, форумы, архивы (нужна регистрация)",
            },
            {
                "source": "LeakRadar",
                "category": "Stealer Logs",
                "url": f"https://leakradar.io/search?q={quote(email)}",
                "title": "Ручная проверка: логи стилеров (нужна регистрация)",
            },
            {
                "source": "Hunter.io",
                "category": "Corporate Email OSINT",
                "url": f"https://hunter.io/search/{quote(domain)}",
                "title": f"Ручная проверка: корпоративные адреса домена @{domain}",
            },
            {
                "source": "DeHashed / LeakPeek",
                "category": "Breach Database",
                "url": "https://leakpeek.com/",
                "title": "Ручная проверка: платные базы паролей и хешей",
            },
        ]
        for pivot in pivots:
            report.add_record(
                ScanRecord(
                    source=pivot["source"],
                    category=pivot["category"],
                    url=pivot["url"],
                    status=RecordStatus.EXTERNAL_LINK,
                    title=pivot["title"],
                )
            )

        report.total_scanned = probed
        report.metadata["automated_sources"] = probed
        report.metadata["pivot_links"] = len(pivots)
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

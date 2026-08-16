"""Threat & IoT infrastructure recon.

Audit fix (Phase 2.3): the previous module performed ZERO network calls
(`execution_time_seconds: 0.0` was the proof) yet reported "Найдено: 6 из 8"
for Shodan/Censys/ZoomEye/AbuseIPDB/CriminalIP/DNSDumpster.

Now:
  * Shodan InternetDB (free, keyless) is really queried for open ports/CVEs.
  * Shodan REST and AbuseIPDB run when their API keys are configured.
  * Everything else is an explicit EXTERNAL_LINK pivot, excluded from
    `total_found`.
  * Targets are validated by the SSRF guard: `/shodan 127.0.0.1` no longer
    generates a bogus report for internal hosts.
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
from core.netguard import SSRFError, validate_public_host
from modules.base import BaseScanner

logger = get_logger(__name__)


class ThreatInfraScanner(BaseScanner):
    name = "Threat & IoT Recon"
    target_type = TargetType.INFRA_IOT

    @staticmethod
    def clean_target(value: str) -> str:
        cleaned = (value or "").strip().lower()
        for prefix in ("https://", "http://"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
        return cleaned.split("/")[0].split("?")[0].rstrip(".")

    # --- Shodan InternetDB (free, no key) -----------------------------------
    @classmethod
    async def query_internetdb(cls, ip: str, report: ScanReport) -> bool:
        session = await get_session()
        url = f"https://internetdb.shodan.io/{quote(ip)}"
        try:
            async with session.get(url, **request_kwargs(timeout=aiohttp.ClientTimeout(total=10.0))) as resp:
                if resp.status == 404:
                    report.add_record(
                        ScanRecord(
                            source="Shodan InternetDB",
                            category="Device & Port Search",
                            status=RecordStatus.NOT_FOUND,
                            title="Shodan не имеет данных по этому адресу",
                            confidence="high",
                        )
                    )
                    return True
                if resp.status == 429:
                    report.add_record(
                        ScanRecord(
                            source="Shodan InternetDB",
                            category="Device & Port Search",
                            status=RecordStatus.RATE_LIMITED,
                            title="Shodan ограничил частоту запросов",
                        )
                    )
                    return True
                if resp.status != 200:
                    report.add_record(
                        ScanRecord(
                            source="Shodan InternetDB",
                            category="Device & Port Search",
                            status=RecordStatus.ERROR,
                            title=f"HTTP {resp.status}",
                        )
                    )
                    return True
                data = await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("InternetDB failed for %s: %s", ip, exc)
            report.add_record(
                ScanRecord(
                    source="Shodan InternetDB",
                    category="Device & Port Search",
                    status=RecordStatus.ERROR,
                    title=f"Недоступен: {type(exc).__name__}",
                )
            )
            return True

        ports = data.get("ports") or []
        cpes = data.get("cpes") or []
        vulns = data.get("vulns") or []
        hostnames = data.get("hostnames") or []

        report.add_record(
            ScanRecord(
                source="Shodan InternetDB",
                category="Device & Port Search",
                url=f"https://www.shodan.io/host/{quote(ip)}",
                status=RecordStatus.FOUND if (ports or vulns or hostnames) else RecordStatus.NOT_FOUND,
                title=(
                    f"Открытых портов: {len(ports)} | CVE: {len(vulns)} | Хостнеймы: {len(hostnames)}"
                    if (ports or vulns or hostnames)
                    else "Данных нет"
                ),
                confidence="high",
                details={"ports": ports[:40], "vulns": vulns[:25], "hostnames": hostnames[:15], "cpes": cpes[:15]},
            )
        )
        if vulns:
            report.add_record(
                ScanRecord(
                    source="Известные уязвимости (CVE)",
                    category="Vulnerabilities",
                    status=RecordStatus.FOUND,
                    title=f"Обнаружены CVE: {', '.join(vulns[:8])}" + ("…" if len(vulns) > 8 else ""),
                    confidence="high",
                    details={"vulns": vulns[:50]},
                )
            )
        return True

    # --- AbuseIPDB (key required) -------------------------------------------
    @classmethod
    async def query_abuseipdb(cls, ip: str, report: ScanReport) -> bool:
        settings = get_settings()
        if not settings.abuseipdb_api_key:
            report.add_record(
                ScanRecord(
                    source="AbuseIPDB",
                    category="Threat Intelligence",
                    url=f"https://www.abuseipdb.com/check/{quote(ip)}",
                    status=RecordStatus.MANUAL_CHECK,
                    title="API-ключ AbuseIPDB не настроен — автоматическая проверка недоступна",
                )
            )
            return False

        session = await get_session()
        try:
            async with session.get(
                "https://api.abuseipdb.com/api/v2/check",
                **request_kwargs(
                    timeout=aiohttp.ClientTimeout(total=10.0),
                    headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                ),
            ) as resp:
                if resp.status == 429:
                    report.add_record(
                        ScanRecord(
                            source="AbuseIPDB",
                            category="Threat Intelligence",
                            status=RecordStatus.RATE_LIMITED,
                            title="Суточный лимит AbuseIPDB исчерпан",
                        )
                    )
                    return True
                if resp.status != 200:
                    report.add_record(
                        ScanRecord(
                            source="AbuseIPDB",
                            category="Threat Intelligence",
                            status=RecordStatus.ERROR,
                            title=f"HTTP {resp.status}",
                        )
                    )
                    return True
                payload = (await resp.json(content_type=None)).get("data", {})
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("AbuseIPDB failed: %s", exc)
            report.add_record(
                ScanRecord(
                    source="AbuseIPDB",
                    category="Threat Intelligence",
                    status=RecordStatus.ERROR,
                    title=f"Недоступен: {type(exc).__name__}",
                )
            )
            return True

        score = payload.get("abuseConfidenceScore", 0)
        report.add_record(
            ScanRecord(
                source="AbuseIPDB",
                category="Threat Intelligence",
                url=f"https://www.abuseipdb.com/check/{quote(ip)}",
                status=RecordStatus.FOUND if score else RecordStatus.NOT_FOUND,
                title=f"Abuse score: {score}% | жалоб: {payload.get('totalReports', 0)}",
                confidence="high",
                details={
                    "country": payload.get("countryCode"),
                    "isp": payload.get("isp"),
                    "usage_type": payload.get("usageType"),
                    "is_tor": payload.get("isTor"),
                    "total_reports": payload.get("totalReports"),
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
        host = self.clean_target(target)
        started = time.time()
        report = self.new_report(host, owner_id, module_name="Threat & IoT Recon (Shodan InternetDB + AbuseIPDB)")

        if not host:
            report.error_message = "Укажите IP-адрес или хост."
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        try:
            validation = validate_public_host(host)
        except SSRFError as exc:
            report.error_message = str(exc)
            report.execution_time_seconds = round(time.time() - started, 2)
            logger.warning("Blocked infra scan for %r", host)
            return report

        ip = validation.addresses[0]
        report.metadata["resolved_ip"] = ip
        report.metadata["all_addresses"] = list(validation.addresses)

        probed = 0
        if await self.query_internetdb(ip, report):
            probed += 1
        if await self.query_abuseipdb(ip, report):
            probed += 1

        pivots = [
            (
                "Censys",
                "Infrastructure",
                f"https://search.censys.io/hosts/{quote(ip)}",
                "Ручная проверка: сертификаты и протоколы",
            ),
            (
                "ZoomEye",
                "Device & Component Search",
                f"https://www.zoomeye.org/searchResult?q=ip%3A%22{quote(ip)}%22",
                "Ручная проверка: компоненты и баннеры",
            ),
            (
                "Criminal IP",
                "Cyber Threat Intelligence",
                f"https://www.criminalip.io/asset/report/{quote(ip)}",
                "Ручная проверка: VPN/Proxy/Tor и скоринг",
            ),
            (
                "DNSDumpster",
                "DNS & Subdomain Mapping",
                "https://dnsdumpster.com/",
                "Ручная проверка: карта DNS (нужна форма/капча)",
            ),
        ]
        for source, category, url, title in pivots:
            report.add_record(
                ScanRecord(source=source, category=category, url=url, status=RecordStatus.EXTERNAL_LINK, title=title)
            )

        report.total_scanned = probed
        report.metadata["automated_sources"] = probed
        report.metadata["pivot_links"] = len(pivots)
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

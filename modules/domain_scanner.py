"""Domain & infrastructure OSINT.

Audit fixes:
  * S3 (High) — SSRF: the scanner fetched `https://{domain}` for arbitrary user
    input (`localhost`, `127.0.0.1`, `169.254.169.254` all passed) with
    `ssl=False` and returned status/Server/<title> of internal pages.
    Now every target is validated through core.netguard before any request,
    and redirects are re-validated hop by hop.
  * S11 — ip-api.com over https.
  * A10 — GeoIP lookups for A records run via asyncio.gather, not sequentially.
  * A7 — DNS resolution delegated to core.dns_utils; shared HTTP session.
  * Phase 2.8 — total_scanned counts sources actually probed.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

import aiohttp

from core.cache import cache_get, cache_set
from core.config import get_settings
from core.dns_utils import resolve_records
from core.http import get_session, request_kwargs, safe_get
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from core.netguard import SSRFError, validate_public_host
from modules.base import BaseScanner

logger = get_logger(__name__)


class DomainScanner(BaseScanner):
    name = "Domain & Infrastructure OSINT"
    target_type = TargetType.DOMAIN

    @staticmethod
    def clean_domain(domain: str) -> str:
        value = (domain or "").strip().lower()
        value = re.sub(r"^[a-z]+://", "", value)
        value = value.split("/")[0].split("?")[0].split("#")[0]
        if value.count(":") == 1:  # strip port, keep IPv6 untouched
            value = value.split(":")[0]
        return value.rstrip(".")

    # --- crt.sh -------------------------------------------------------------
    @classmethod
    async def get_subdomains_crtsh(cls, domain: str) -> dict[str, Any]:
        settings = get_settings()
        cache_key = f"crtsh:{domain}"
        cached = await cache_get(cache_key)
        if cached is not None:
            return cached

        result: dict[str, Any] = {"subdomains": [], "error": None}
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        session = await get_session()
        try:
            async with session.get(url, **request_kwargs(timeout=aiohttp.ClientTimeout(total=20.0))) as resp:
                if resp.status == 429:
                    result["error"] = "crt.sh ограничил частоту запросов (429)"
                    return result
                if resp.status != 200:
                    result["error"] = f"crt.sh вернул HTTP {resp.status}"
                    return result
                data = await resp.json(content_type=None)
        except TimeoutError:
            result["error"] = "таймаут crt.sh"
            return result
        except (aiohttp.ClientError, ValueError) as exc:
            logger.info("crt.sh failed for %s: %s", domain, exc)
            result["error"] = f"ошибка crt.sh: {type(exc).__name__}"
            return result

        subdomains: set[str] = set()
        for entry in data or []:
            for candidate in str(entry.get("name_value", "")).split("\n"):
                candidate = candidate.strip().lower()
                if candidate.endswith(domain) and "*" not in candidate:
                    subdomains.add(candidate)
        result["subdomains"] = sorted(subdomains)
        await cache_set(cache_key, result, settings.cache_ttl_crtsh)
        return result

    # --- GeoIP --------------------------------------------------------------
    @classmethod
    async def get_ip_info(cls, ip: str) -> dict[str, Any]:
        # S11: https instead of http.
        url = (
            f"https://ip-api.com/json/{ip}"
            "?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,query"
        )
        session = await get_session()
        try:
            async with session.get(url, **request_kwargs(timeout=aiohttp.ClientTimeout(total=8.0))) as resp:
                if resp.status == 429:
                    return {"error": "ip-api rate limit (45 req/min)"}
                if resp.status != 200:
                    return {"error": f"ip-api HTTP {resp.status}"}
                data = await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("GeoIP lookup failed for %s: %s", ip, exc)
            return {"error": f"{type(exc).__name__}"}
        if data.get("status") != "success":
            return {"error": data.get("message", "unknown")}
        return data

    # --- HTTP surface -------------------------------------------------------
    @classmethod
    async def get_http_security(cls, domain: str) -> dict[str, Any]:
        """Fetch the site through the SSRF-guarded client."""
        result: dict[str, Any] = {}
        try:
            resp = await safe_get(f"https://{domain}", max_redirects=3, max_bytes=200_000)
        except SSRFError as exc:
            return {"error": f"заблокировано защитой SSRF: {exc}"}
        except TimeoutError:
            return {"error": "таймаут HTTP-запроса"}
        except aiohttp.ClientError as exc:
            return {"error": f"ошибка HTTP: {type(exc).__name__}"}

        result["status_code"] = resp.status
        result["server"] = resp.headers.get("Server", "Unknown")
        result["hsts"] = "Strict-Transport-Security" in resp.headers
        result["x_frame_options"] = resp.headers.get("X-Frame-Options", "Not configured")
        result["csp"] = "Content-Security-Policy" in resp.headers
        result["final_url"] = resp.url

        match = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
        if match:
            # Bound the title: a hostile site with a 4000-char <title> used to
            # push the Telegram message over the 4096 limit (audit: business logic #5).
            title = re.sub(r"\s+", " ", match.group(1)).strip()
            result["title"] = title[:200]
        return result

    # --- main ---------------------------------------------------------------
    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        domain = self.clean_domain(target)
        started = time.time()
        report = self.new_report(domain, owner_id, module_name="Domain & Infrastructure OSINT (DNS + crt.sh)")

        if not domain or "." not in domain:
            report.error_message = "Некорректный домен. Пример: example.com"
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        # S3: validate before any outbound request.
        try:
            validate_public_host(domain)
        except SSRFError as exc:
            report.error_message = str(exc)
            report.execution_time_seconds = round(time.time() - started, 2)
            logger.warning("Blocked SSRF attempt for %r", domain)
            return report

        sources = 0

        # 1. DNS — each queried record type counts as one probed source, so
        # `total_scanned` can never be smaller than the number of hits it produced.
        dns_result = await resolve_records(domain)
        dns_records = dns_result["records"]
        sources += len(dns_records)
        report.metadata["dns"] = dns_records
        if dns_result["errors"]:
            report.metadata["dns_errors"] = dns_result["errors"]

        # 2. GeoIP for A records — concurrently (A10)
        ip_addresses = dns_records.get("A", [])
        if ip_addresses:
            infos = await asyncio.gather(*(self.get_ip_info(ip) for ip in ip_addresses), return_exceptions=True)
            for ip, info in zip(ip_addresses, infos, strict=False):
                sources += 1
                if isinstance(info, BaseException) or info.get("error"):
                    err = info if isinstance(info, BaseException) else info.get("error")
                    report.add_record(
                        ScanRecord(
                            source=f"IP Host: {ip}",
                            category="Network / Infrastructure",
                            status=RecordStatus.ERROR,
                            title=f"GeoIP недоступен: {err}",
                            details={"ip": ip},
                        )
                    )
                    continue
                report.add_record(
                    ScanRecord(
                        source=f"IP Host: {ip}",
                        category="Network / Infrastructure",
                        status=RecordStatus.FOUND,
                        title=f"{info.get('isp', 'Unknown ISP')} ({info.get('city', '')}, {info.get('country', '')})".strip(),
                        confidence="high",
                        details=info,
                    )
                )

        for mx in dns_records.get("MX", []):
            report.add_record(
                ScanRecord(
                    source="Mail Server (MX)",
                    category="Email Infra",
                    status=RecordStatus.FOUND,
                    title=mx,
                    confidence="high",
                    details={"mx": mx},
                )
            )

        for txt in dns_records.get("TXT", []):
            if any(k in txt.lower() for k in ("spf", "dmarc", "google-site-verification", "domainkey", "github")):
                report.add_record(
                    ScanRecord(
                        source="DNS Security/Verification TXT",
                        category="DNS Record",
                        status=RecordStatus.FOUND,
                        title=txt[:120] + ("…" if len(txt) > 120 else ""),
                        confidence="high",
                        details={"full_txt": txt[:500]},
                    )
                )

        # 3. HTTP surface
        http_sec = await self.get_http_security(domain)
        sources += 1
        if http_sec.get("error"):
            report.add_record(
                ScanRecord(
                    source="Web Application",
                    category="Web Tech",
                    status=RecordStatus.ERROR,
                    title=f"HTTP-проверка не выполнена: {http_sec['error']}",
                )
            )
        else:
            report.add_record(
                ScanRecord(
                    source="Web Application",
                    category="Web Tech",
                    url=f"https://{domain}",
                    status=RecordStatus.FOUND,
                    title=f"HTTP {http_sec.get('status_code')} — {http_sec.get('title') or 'без заголовка'}",
                    confidence="high",
                    details=http_sec,
                )
            )

        # 4. crt.sh
        crt = await self.get_subdomains_crtsh(domain)
        sources += 1
        subdomains = crt["subdomains"]
        report.metadata["subdomains_count"] = len(subdomains)
        if crt["error"]:
            report.add_record(
                ScanRecord(
                    source="crt.sh (Certificate Transparency)",
                    category="Subdomains",
                    status=RecordStatus.ERROR,
                    title=f"Субдомены не получены: {crt['error']}",
                )
            )
            report.add_warning(f"crt.sh недоступен: {crt['error']} — список субдоменов неполный.")
        else:
            for sub in subdomains[:25]:
                report.add_record(
                    ScanRecord(
                        source=sub,
                        category="Subdomains (crt.sh)",
                        url=f"https://{sub}",
                        status=RecordStatus.FOUND,
                        title="Субдомен из Certificate Transparency",
                        confidence="high",
                        details={"subdomain": sub},
                    )
                )
            if len(subdomains) > 25:
                report.metadata["subdomains_truncated"] = len(subdomains) - 25

        report.total_scanned = sources + len(subdomains)
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

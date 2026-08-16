"""Email OSINT.

Audit fixes (Phase 2.2 and 2.8):
  * `holehe ... --csv <path>` never worked: `-C/--csv` is a boolean flag and
    holehe writes `holehe_<ts>_<email>_results.csv` into the CURRENT directory.
    Verified: `holehe: error: unrecognized arguments: /tmp/hh.csv`.
    => run in an isolated cwd and read the produced file from there.
  * The CSV was parsed positionally (`parts[3]` == `frequent_rate_limit`), i.e.
    even a working run would have reported the wrong column. Real header:
    `name,domain,method,frequent_rate_limit,rateLimit,exists,...`
    => parsed with csv.DictReader by column name.
  * `total_scanned = 125` was hardcoded; now counted from actual output.
  * Rate-limited sites are surfaced as RATE_LIMITED instead of "clean".
  * DNS logic delegated to core.dns_utils (was duplicated).
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import os
import re
import shutil
import tempfile
import time
from typing import Any

import aiohttp

from core.config import get_settings
from core.dns_utils import mail_security
from core.http import get_session, request_kwargs
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner

logger = get_logger(__name__)

EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$")

DISPOSABLE_DOMAINS = frozenset(
    {
        "10minutemail.com",
        "guerrillamail.com",
        "mailinator.com",
        "tempmail.com",
        "throwawaymail.com",
        "yopmail.com",
        "trashmail.com",
        "getairmail.com",
        "sharklasers.com",
        "dispostable.com",
        "maildrop.cc",
        "dropmail.me",
        "temp-mail.org",
        "fakemail.net",
        "mohmal.com",
        "emailondeck.com",
    }
)


class EmailScanner(BaseScanner):
    name = "Email Intelligence"
    target_type = TargetType.EMAIL

    @staticmethod
    def is_valid_email(email: str) -> bool:
        candidate = (email or "").strip()
        return bool(candidate) and len(candidate) <= 254 and bool(EMAIL_RE.match(candidate))

    # --- Gravatar (kept: audit says it works correctly) ---------------------
    @classmethod
    async def check_gravatar(cls, email: str) -> dict[str, Any] | None:
        email_hash = hashlib.md5(email.strip().lower().encode("utf-8"), usedforsecurity=False).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"

        session = await get_session()
        try:
            async with session.get(url, **request_kwargs(timeout=aiohttp.ClientTimeout(total=6.0))) as resp:
                if resp.status == 404:
                    return None
                if resp.status == 429:
                    logger.info("Gravatar rate limited for %s", email)
                    return {"rate_limited": True}
                if resp.status != 200:
                    logger.info("Gravatar returned HTTP %s for %s", resp.status, email)
                    return None
                data = await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as exc:
            logger.info("Gravatar lookup failed for %s: %s", email, exc)
            return None

        entries = data.get("entry") or []
        entry = entries[0] if entries else {}
        return {
            "hash": email_hash,
            "profile_url": entry.get("profileUrl"),
            "preferred_username": entry.get("preferredUsername"),
            "display_name": entry.get("displayName"),
            "avatar_url": entry.get("thumbnailUrl", avatar_url),
            "about_me": entry.get("aboutMe"),
        }

    # --- holehe -------------------------------------------------------------
    @staticmethod
    def holehe_available() -> bool:
        return shutil.which("holehe") is not None

    @classmethod
    async def run_holehe_cli(cls, email: str) -> dict[str, Any]:
        """Run holehe correctly. Returns {'records': [...], 'checked': int, 'error': str|None}."""
        settings = get_settings()
        outcome: dict[str, Any] = {"records": [], "checked": 0, "rate_limited": 0, "error": None}

        if not settings.enable_holehe or not cls.holehe_available():
            outcome["error"] = "holehe не установлен или отключён"
            return outcome

        workdir = tempfile.mkdtemp(prefix="holehe-")
        try:
            proc = await asyncio.create_subprocess_exec(  # exec, not shell (S8)
                "holehe",
                email,
                "--only-used",
                "--no-color",
                "-C",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=workdir,  # holehe writes the CSV into cwd
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=settings.holehe_timeout)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                outcome["error"] = f"таймаут holehe ({settings.holehe_timeout} с)"
                return outcome

            # NOTE: holehe 1.61 exits with code 1 even on a fully successful run
            # (verified empirically). The CSV is therefore authoritative; the exit
            # code is only reported when no output was produced.
            csv_files = [f for f in os.listdir(workdir) if f.endswith(".csv")]
            if not csv_files:
                stderr_text = stderr_b.decode("utf-8", errors="ignore").strip()
                logger.error("holehe produced no CSV (rc=%s): %s", proc.returncode, stderr_text[-400:])
                outcome["error"] = f"holehe не создал CSV-файл (код {proc.returncode}, изменился формат вывода?)"
                return outcome
            if proc.returncode != 0:
                logger.info("holehe exited %s but produced output; parsing it", proc.returncode)

            csv_path = os.path.join(workdir, csv_files[0])
            with open(csv_path, encoding="utf-8", errors="ignore", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    outcome["checked"] += 1
                    exists = str(row.get("exists", "")).strip().lower() == "true"
                    rate_limited = str(row.get("rateLimit", "")).strip().lower() == "true"
                    site = (row.get("name") or "").strip()
                    domain = (row.get("domain") or "").strip()
                    if not site:
                        continue
                    if exists:
                        outcome["records"].append(
                            ScanRecord(
                                source=site,
                                category="Email Registration (holehe)",
                                url=f"https://{domain}" if domain else None,
                                status=RecordStatus.FOUND,
                                title=f"Аккаунт зарегистрирован ({row.get('method', 'n/a')})",
                                confidence="high",
                                details={
                                    "domain": domain,
                                    "method": row.get("method"),
                                    "email_recovery": row.get("emailrecovery") or None,
                                    "phone_hint": row.get("phoneNumber") or None,
                                },
                            )
                        )
                    elif rate_limited:
                        outcome["rate_limited"] += 1
        except FileNotFoundError:
            outcome["error"] = "holehe не найден в PATH"
        except OSError as exc:
            logger.exception("holehe execution failed")
            outcome["error"] = f"ошибка запуска holehe: {exc}"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        return outcome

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
        report = self.new_report(email, owner_id, module_name="Email Intelligence (DNS + Gravatar + holehe)")

        if not self.is_valid_email(email):
            report.error_message = "Неверный формат адреса электронной почты."
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        domain = email.split("@")[-1]
        sources_probed = 0

        # 1. DNS / mail security
        dns_info = await mail_security(domain)
        sources_probed += 1
        report.metadata["dns"] = dns_info
        if dns_info["has_mx"]:
            report.add_record(
                ScanRecord(
                    source="Почтовая инфраструктура (MX)",
                    category="Email Infra",
                    status=RecordStatus.FOUND,
                    title=f"MX найдены: {', '.join(dns_info['mx_records'][:3])}",
                    confidence="high",
                    details={
                        "mx": dns_info["mx_records"],
                        "spf": dns_info["spf_record"],
                        "dmarc": dns_info["dmarc_record"],
                    },
                )
            )
        else:
            report.add_record(
                ScanRecord(
                    source="Почтовая инфраструктура (MX)",
                    category="Email Infra",
                    status=RecordStatus.NOT_FOUND,
                    title="MX-записи отсутствуют — домен не принимает почту",
                )
            )

        # 2. Disposable
        sources_probed += 1
        if domain in DISPOSABLE_DOMAINS:
            report.add_record(
                ScanRecord(
                    source="Disposable Mail Detector",
                    category="Risk / Security",
                    status=RecordStatus.FOUND,
                    title="Временный/одноразовый почтовый сервис (High Risk)",
                    confidence="high",
                    details={"domain": domain, "type": "temporary_email"},
                )
            )
        report.metadata["is_disposable"] = domain in DISPOSABLE_DOMAINS

        # 3. Gravatar
        sources_probed += 1
        gravatar = await self.check_gravatar(email)
        if gravatar and gravatar.get("rate_limited"):
            report.add_record(
                ScanRecord(
                    source="Gravatar",
                    category="Social / Profile",
                    status=RecordStatus.RATE_LIMITED,
                    title="Gravatar ограничил частоту запросов — результат неизвестен",
                )
            )
        elif gravatar:
            report.metadata["gravatar"] = gravatar
            label = gravatar.get("display_name") or gravatar.get("preferred_username") or "профиль"
            report.add_record(
                ScanRecord(
                    source="Gravatar",
                    category="Social / Profile",
                    url=gravatar.get("profile_url"),
                    status=RecordStatus.FOUND,
                    title=f"Профиль Gravatar: {label}",
                    confidence="high",
                    details=gravatar,
                )
            )

        # 4. holehe
        holehe = await self.run_holehe_cli(email)
        sources_probed += int(holehe["checked"])
        for record in holehe["records"]:
            report.add_record(record)
        if holehe["error"]:
            report.add_warning(
                f"Проверка регистраций (holehe) не выполнена: {holehe['error']}. "
                "Результат по 120+ сервисам отсутствует — это не значит, что аккаунтов нет."
            )
        if holehe["rate_limited"]:
            report.add_record(
                ScanRecord(
                    source=f"holehe: {holehe['rate_limited']} сервис(ов) с rate-limit",
                    category="Email Registration (holehe)",
                    status=RecordStatus.RATE_LIMITED,
                    title="Часть сервисов ответила ограничением частоты — данные неполные",
                )
            )
        report.metadata["holehe_checked"] = holehe["checked"]

        report.total_scanned = sources_probed
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

import asyncio
import hashlib
import json
import os
import re
import shlex
import tempfile
import time
import aiohttp
import dns.resolver
from typing import Optional
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "guerrillamail.com", "mailinator.com", "tempmail.com",
    "throwawaymail.com", "yopmail.com", "trashmail.com", "getairmail.com",
    "sharklasers.com", "dispostable.com", "maildrop.cc", "dropmail.me"
}


class EmailScanner:
    @staticmethod
    def is_valid_email(email: str) -> bool:
        pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
        return bool(re.match(pattern, email.strip()))

    @classmethod
    async def check_mx_and_dns(cls, domain: str) -> dict:
        """
        Queries MX and SPF/DMARC records for the domain.
        """
        results = {"has_mx": False, "mx_records": [], "spf_record": None, "dmarc_record": None}
        
        loop = asyncio.get_event_loop()
        def _resolve_dns():
            res = {}
            # MX check
            try:
                answers = dns.resolver.resolve(domain, 'MX', lifetime=4.0)
                res["has_mx"] = True
                res["mx_records"] = [str(r.exchange).rstrip('.') for r in answers]
            except Exception:
                res["has_mx"] = False
                res["mx_records"] = []

            # TXT / SPF check
            try:
                txt_answers = dns.resolver.resolve(domain, 'TXT', lifetime=4.0)
                for r in txt_answers:
                    txt_str = "".join([s.decode('utf-8', errors='ignore') if isinstance(s, bytes) else str(s) for s in r.strings])
                    if "v=spf1" in txt_str:
                        res["spf_record"] = txt_str
            except Exception:
                pass

            # DMARC check
            try:
                dmarc_answers = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT', lifetime=4.0)
                for r in dmarc_answers:
                    txt_str = "".join([s.decode('utf-8', errors='ignore') if isinstance(s, bytes) else str(s) for s in r.strings])
                    if "v=DMARC1" in txt_str:
                        res["dmarc_record"] = txt_str
            except Exception:
                pass

            return res

        try:
            return await loop.run_in_executor(None, _resolve_dns)
        except Exception:
            return results

    @classmethod
    async def check_gravatar(cls, email: str) -> Optional[dict]:
        """
        Checks Gravatar for avatar, username, bio, and linked accounts.
        """
        email_hash = hashlib.md5(email.strip().lower().encode('utf-8')).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=5.0)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        entry = data.get("entry", [{}])[0]
                        return {
                            "hash": email_hash,
                            "profile_url": entry.get("profileUrl"),
                            "preferred_username": entry.get("preferredUsername"),
                            "display_name": entry.get("displayName"),
                            "avatar_url": entry.get("thumbnailUrl", avatar_url),
                            "about_me": entry.get("aboutMe")
                        }
        except Exception:
            pass
        return None

    @classmethod
    async def run_holehe_cli(cls, email: str) -> list:
        """
        Runs holehe CLI to check 120+ platforms for account registration.
        """
        records = []
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp_file:
            tmp_csv_path = tmp_file.name

        try:
            cmd = f"holehe {shlex.quote(email)} --only-used --no-color --csv {shlex.quote(tmp_csv_path)}"
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=45.0)
            except asyncio.TimeoutError:
                proc.kill()
                return records

            # Parse CSV output
            if os.path.exists(tmp_csv_path) and os.path.getsize(tmp_csv_path) > 0:
                with open(tmp_csv_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                    if len(lines) > 1:
                        # header: name,email,domain,exists,rateLimit,others
                        for line in lines[1:]:
                            parts = [p.strip() for p in line.split(",")]
                            if len(parts) >= 4 and parts[3].lower() == "true":
                                site_name = parts[0]
                                records.append(ScanRecord(
                                    source=site_name,
                                    category="Email Registration",
                                    url=f"https://{parts[2]}" if len(parts) > 2 and parts[2] else None,
                                    status=RecordStatus.FOUND,
                                    details={"registered": True, "domain": parts[2] if len(parts) > 2 else ""}
                                ))
        except Exception:
            pass
        finally:
            if os.path.exists(tmp_csv_path):
                os.remove(tmp_csv_path)

        return records

    @classmethod
    async def scan(cls, email: str) -> ScanReport:
        """
        Full email intelligence scan combining DNS, Disposable check, Gravatar, and Holehe.
        """
        email = email.strip().lower()
        start_time = time.time()
        report = ScanReport(
            scan_id=f"email_{int(start_time)}",
            target=email,
            target_type=TargetType.EMAIL,
            module_name="Holehe & Email Intelligence Suite",
            total_scanned=125
        )

        if not cls.is_valid_email(email):
            report.error_message = "Неверный формат адреса электронной почты."
            report.execution_time_seconds = round(time.time() - start_time, 2)
            return report

        domain = email.split("@")[-1]
        is_disposable = domain in DISPOSABLE_DOMAINS

        # 1. DNS check
        dns_info = await cls.check_mx_and_dns(domain)
        report.metadata["dns"] = dns_info
        report.metadata["is_disposable"] = is_disposable

        if is_disposable:
            report.add_record(ScanRecord(
                source="Disposable Mail Detector",
                category="Risk / Security",
                status=RecordStatus.FOUND,
                title="Временный/Одноразовый почтовый сервис (High Risk)",
                details={"domain": domain, "type": "temporary_email"}
            ))

        # 2. Gravatar check
        gravatar_info = await cls.check_gravatar(email)
        if gravatar_info:
            report.metadata["gravatar"] = gravatar_info
            report.add_record(ScanRecord(
                source="Gravatar",
                category="Social / Profile",
                url=gravatar_info.get("profile_url"),
                status=RecordStatus.FOUND,
                title=f"Профиль Gravatar: {gravatar_info.get('displayName', gravatar_info.get('preferred_username', ''))}",
                details=gravatar_info
            ))

        # 3. Holehe registration scan
        holehe_records = await cls.run_holehe_cli(email)
        for rec in holehe_records:
            report.add_record(rec)

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report

import asyncio
import time
import aiohttp
from typing import Optional
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType


class LeakReputationScanner:
    @classmethod
    async def scan(cls, email: str) -> ScanReport:
        email = email.strip().lower()
        start_time = time.time()
        report = ScanReport(
            scan_id=f"leak_{int(start_time)}",
            target=email,
            target_type=TargetType.LEAK_REPUTATION,
            module_name="Breach & Reputation Suite (HIBP, EmailRep, IntelX)",
            total_scanned=8
        )

        domain = email.split("@")[-1] if "@" in email else ""

        # 1. Query EmailRep.io API
        try:
            url = f"https://emailrep.io/{email}"
            headers = {"User-Agent": "OSINT-Suite-Bot/2.0"}
            async with aiohttp.ClientSession(headers=headers) as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=5.0)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        reputation = data.get("reputation", "unknown")
                        suspicious = data.get("suspicious", False)
                        details = data.get("details", {})
                        
                        report.add_record(ScanRecord(
                            source="EmailRep.io (Репутация и утечки)",
                            category="Threat Intelligence",
                            url="https://emailrep.io",
                            status=RecordStatus.FOUND,
                            title=f"Репутация: {reputation.upper()} | Подозрительный: {'Да (High Risk)' if suspicious else 'Нет'}",
                            details={
                                "reputation": reputation,
                                "suspicious": suspicious,
                                "credentials_leaked": details.get("credentials_leaked", False),
                                "data_breach": details.get("data_breach", False),
                                "first_seen": details.get("first_seen", "N/A"),
                                "last_seen": details.get("last_seen", "N/A"),
                                "domain_exists": details.get("domain_exists", True),
                                "deliverable": details.get("deliverable", True),
                                "spam": details.get("spam", False)
                            }
                        ))
        except Exception:
            pass

        # 2. Have I Been Pwned Search Link
        report.add_record(ScanRecord(
            source="Have I Been Pwned (HIBP)",
            category="Breach Database",
            url=f"https://haveibeenpwned.com/account/{email}",
            status=RecordStatus.FOUND,
            title="Проверить в базе утечек HIBP (14+ млрд скомпрометированных записей)",
            details={"email": email}
        ))

        # 3. Epieos Recon (Google ID / Calendar / Maps)
        report.add_record(ScanRecord(
            source="Epieos OSINT",
            category="Identity Recon",
            url=f"https://tools.epieos.com/?q={email}",
            status=RecordStatus.FOUND,
            title="Epieos — поиск скрытых профилей Google, альбомов и сервисов",
            details={"email": email}
        ))

        # 4. IntelX (Intelligence X) Deep Search
        report.add_record(ScanRecord(
            source="Intelligence X (IntelX)",
            category="Breach & Darknet Search",
            url=f"https://intelx.io/?s={email}",
            status=RecordStatus.FOUND,
            title="IntelX — поиск по архивам Darknet, пастам, форумам и утечкам",
            details={"email": email}
        ))

        # 5. LeakRadar (Stealer Logs)
        report.add_record(ScanRecord(
            source="LeakRadar (Stealer Logs & Malware)",
            category="Stealer Logs",
            url=f"https://leakradar.io/?search={email}",
            status=RecordStatus.FOUND,
            title="LeakRadar — проверка в логах RedLine, Vidar, Racoon стилеров",
            details={"email": email}
        ))

        # 6. Hunter.io Domain & Email Search
        if domain:
            report.add_record(ScanRecord(
                source="Hunter.io (Domain Search)",
                category="Corporate Email OSINT",
                url=f"https://hunter.io/search/{domain}",
                status=RecordStatus.FOUND,
                title=f"Hunter.io — поиск корпоративных email адресов домена @{domain}",
                details={"domain": domain}
            ))

        # 7. DeHashed / LeakPeek
        report.add_record(ScanRecord(
            source="DeHashed & LeakPeek",
            category="Breach Database",
            url=f"https://leakpeek.com/",
            status=RecordStatus.FOUND,
            title="Поиск паролей, хешей и связанных утечек в базах DeHashed / LeakPeek",
            details={"email": email}
        ))

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report

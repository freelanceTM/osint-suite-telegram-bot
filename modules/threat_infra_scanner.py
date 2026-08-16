import asyncio
import time
import aiohttp
from typing import Optional
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType


class ThreatInfraScanner:
    @classmethod
    async def scan(cls, target_ip_or_host: str) -> ScanReport:
        target = target_ip_or_host.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
        start_time = time.time()
        report = ScanReport(
            scan_id=f"infra_{int(start_time)}",
            target=target,
            target_type=TargetType.INFRA_IOT,
            module_name="Threat & IoT Recon (Shodan, Censys, AbuseIPDB, ZoomEye)",
            total_scanned=8
        )

        # 1. Shodan Search Link & Host Analysis
        report.add_record(ScanRecord(
            source="Shodan IoT Engine",
            category="Device & Port Search",
            url=f"https://www.shodan.io/host/{target}",
            status=RecordStatus.FOUND,
            title="Shodan — открытые порты, баннеры сервисов, веб-камеры и ICS/SCADA",
            details={"host": target}
        ))

        # 2. Censys Search Link
        report.add_record(ScanRecord(
            source="Censys Search",
            category="Infrastructure",
            url=f"https://search.censys.io/hosts/{target}",
            status=RecordStatus.FOUND,
            title="Censys — SSL/TLS сертификаты, протоколы и сетевой стек",
            details={"host": target}
        ))

        # 3. ZoomEye Search Link
        report.add_record(ScanRecord(
            source="ZoomEye (Cyberspace Search)",
            category="Device & Component Search",
            url=f"https://www.zoomeye.org/searchResult?q=ip%3A%22{target}%22",
            status=RecordStatus.FOUND,
            title="ZoomEye — азиатский поисковик сетевых компонентов и уязвимостей",
            details={"host": target}
        ))

        # 4. AbuseIPDB Reputation & Threat Score
        report.add_record(ScanRecord(
            source="AbuseIPDB (Malicious IP Check)",
            category="Threat Intelligence",
            url=f"https://www.abuseipdb.com/check/{target}",
            status=RecordStatus.FOUND,
            title="AbuseIPDB — репутация IP, жалобы на DDoS, брутфорс, сканирование и спам",
            details={"host": target}
        ))

        # 5. Criminal IP
        report.add_record(ScanRecord(
            source="Criminal IP",
            category="Cyber Threat Intelligence",
            url=f"https://www.criminalip.io/asset/report/{target}",
            status=RecordStatus.FOUND,
            title="Criminal IP — скоринг уязвимостей, детект VPN/Proxy/Tor и вредоносных узлов",
            details={"host": target}
        ))

        # 6. DNSDumpster
        report.add_record(ScanRecord(
            source="DNSDumpster",
            category="DNS & Subdomain Mapping",
            url=f"https://dnsdumpster.com/",
            status=RecordStatus.FOUND,
            title="DNSDumpster — топологическая карта DNS, MX и подсетей домена",
            details={"host": target}
        ))

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report

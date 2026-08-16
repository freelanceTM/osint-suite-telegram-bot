import asyncio
import json
import re
import socket
import ssl
import time
import aiohttp
import dns.resolver
from typing import List, Dict, Any, Optional
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType


class DomainScanner:
    @staticmethod
    def clean_domain(domain: str) -> str:
        domain = domain.strip().lower()
        domain = re.sub(r'^https?://', '', domain)
        domain = domain.split('/')[0].split(':')[0]
        return domain

    @classmethod
    async def get_dns_records(cls, domain: str) -> Dict[str, List[str]]:
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA']
        
        loop = asyncio.get_event_loop()
        def _resolve():
            res = {}
            for r_type in record_types:
                try:
                    answers = dns.resolver.resolve(domain, r_type, lifetime=3.0)
                    if r_type == 'MX':
                        res[r_type] = [f"{r.preference} {r.exchange}" for r in answers]
                    elif r_type == 'TXT':
                        res[r_type] = ["".join([s.decode('utf-8', errors='ignore') if isinstance(s, bytes) else str(s) for s in r.strings]) for r in answers]
                    else:
                        res[r_type] = [str(r) for r in answers]
                except Exception:
                    res[r_type] = []
            return res

        try:
            return await loop.run_in_executor(None, _resolve)
        except Exception:
            return records

    @classmethod
    async def get_subdomains_crtsh(cls, domain: str) -> List[str]:
        """
        Extracts subdomains from Certificate Transparency (crt.sh) logs.
        """
        subdomains = set()
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10.0)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data:
                            name_val = entry.get("name_value", "")
                            for sub in name_val.split("\n"):
                                sub = sub.strip().lower()
                                if sub.endswith(domain) and not "*" in sub:
                                    subdomains.add(sub)
        except Exception:
            pass
        return sorted(list(subdomains))

    @classmethod
    async def get_ip_info(cls, ip: str) -> Dict[str, Any]:
        """
        Fetches IP Geolocation and ASN information.
        """
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=5.0)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            return data
        except Exception:
            pass
        return {}

    @classmethod
    async def get_http_security(cls, domain: str) -> Dict[str, Any]:
        """
        Inspects HTTP response, security headers, and title.
        """
        result = {}
        url = f"https://{domain}"
        try:
            async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=6.0), allow_redirects=True) as resp:
                    result["status_code"] = resp.status
                    result["server"] = resp.headers.get("Server", "Unknown")
                    result["hsts"] = "Strict-Transport-Security" in resp.headers
                    result["x_frame_options"] = resp.headers.get("X-Frame-Options", "Not configured")
                    result["csp"] = "Content-Security-Policy" in resp.headers
                    
                    text = await resp.text(errors="ignore")
                    title_match = re.search(r'<title[^>]*>(.*?)</title>', text, re.IGNORECASE | re.DOTALL)
                    result["title"] = title_match.group(1).strip() if title_match else None
        except Exception as e:
            result["error"] = str(e)
        return result

    @classmethod
    async def scan(cls, domain_input: str) -> ScanReport:
        """
        Full domain & infrastructure OSINT scan.
        """
        domain = cls.clean_domain(domain_input)
        start_time = time.time()
        report = ScanReport(
            scan_id=f"dom_{int(start_time)}",
            target=domain,
            target_type=TargetType.DOMAIN,
            module_name="Domain & Infrastructure OSINT (theHarvester Engine)",
            total_scanned=1
        )

        if not domain or "." not in domain:
            report.error_message = "Некорректный домен. Пример: `example.com`"
            report.execution_time_seconds = round(time.time() - start_time, 2)
            return report

        # 1. DNS Resolution & Records
        dns_records = await cls.get_dns_records(domain)
        report.metadata["dns"] = dns_records

        # A Records (IPs)
        ip_addresses = dns_records.get("A", [])
        for ip in ip_addresses:
            ip_data = await cls.get_ip_info(ip)
            report.add_record(ScanRecord(
                source=f"IP Host: {ip}",
                category="Network / Infrastructure",
                url=f"http://{ip}",
                status=RecordStatus.FOUND,
                title=f"{ip_data.get('isp', 'Unknown ISP')} ({ip_data.get('city', '')}, {ip_data.get('country', '')})",
                details=ip_data
            ))

        # MX Records (Mail Servers)
        for mx in dns_records.get("MX", []):
            report.add_record(ScanRecord(
                source=f"Mail Server (MX)",
                category="Email Infra",
                status=RecordStatus.FOUND,
                title=mx,
                details={"mx": mx}
            ))

        # TXT Records (SPF / DMARC / Tokens)
        for txt in dns_records.get("TXT", []):
            if any(k in txt.lower() for k in ["spf", "dmarc", "google-site-verification", "domainkey", "github"]):
                report.add_record(ScanRecord(
                    source="DNS Security/Verification TXT",
                    category="DNS Record",
                    status=RecordStatus.FOUND,
                    title=txt[:80] + ("..." if len(txt) > 80 else ""),
                    details={"full_txt": txt}
                ))

        # 2. HTTP Security & Web Tech
        http_sec = await cls.get_http_security(domain)
        if "status_code" in http_sec:
            report.add_record(ScanRecord(
                source="Web Application",
                category="Web Tech",
                url=f"https://{domain}",
                status=RecordStatus.FOUND,
                title=f"HTTP {http_sec.get('status_code')} - {http_sec.get('title', 'No Title')}",
                details=http_sec
            ))

        # 3. Subdomain Enumeration (crt.sh)
        subdomains = await cls.get_subdomains_crtsh(domain)
        report.metadata["subdomains_count"] = len(subdomains)
        report.total_scanned = len(subdomains) + 5

        for sub in subdomains[:20]: # Top 20 subdomains in TG report
            report.add_record(ScanRecord(
                source=f"Subdomain: {sub}",
                category="Subdomains (crt.sh)",
                url=f"https://{sub}",
                status=RecordStatus.FOUND,
                title=sub,
                details={"subdomain": sub}
            ))

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report

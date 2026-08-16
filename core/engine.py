import asyncio
import os
import tempfile
from typing import Dict, Any, Optional
from core.models import ScanReport, TargetType
from core.formatters import ReportFormatter
from modules.username_scanner import UsernameScanner
from modules.email_scanner import EmailScanner
from modules.domain_scanner import DomainScanner
from modules.phone_scanner import PhoneScanner
from modules.ghunt_scanner import GHuntScanner
from modules.exif_scanner import ExifScanner
from modules.leak_reputation_scanner import LeakReputationScanner
from modules.threat_infra_scanner import ThreatInfraScanner


class OSINTEngine:
    @classmethod
    def detect_target_type(cls, target: str) -> TargetType:
        target = target.strip()
        if target.startswith("+") or (target.replace(" ", "").isdigit() and len(target) >= 10):
            return TargetType.PHONE
        if "@" in target and "." in target:
            return TargetType.EMAIL
        if "." in target and not " " in target and not target.startswith("@"):
            return TargetType.DOMAIN
        return TargetType.USERNAME

    @classmethod
    async def run_scan(
        cls, 
        target: str, 
        scan_type: Optional[TargetType] = None, 
        mode: str = "fast",
        extra_data: Optional[Any] = None
    ) -> (ScanReport, str):
        """
        Executes the appropriate scan and returns (ScanReport, html_file_path).
        """
        if scan_type is None:
            scan_type = cls.detect_target_type(target)

        report: ScanReport
        if scan_type == TargetType.USERNAME:
            if mode == "sherlock":
                report = await UsernameScanner.scan_sherlock(target)
            else:
                report = await UsernameScanner.scan_fast(target)

        elif scan_type == TargetType.EMAIL:
            report = await EmailScanner.scan(target)

        elif scan_type == TargetType.LEAK_REPUTATION:
            report = await LeakReputationScanner.scan(target)

        elif scan_type == TargetType.DOMAIN:
            report = await DomainScanner.scan(target)

        elif scan_type == TargetType.INFRA_IOT:
            report = await ThreatInfraScanner.scan(target)

        elif scan_type == TargetType.PHONE:
            report = await PhoneScanner.scan(target)

        elif scan_type == TargetType.GOOGLE:
            report = await GHuntScanner.scan(target)

        elif scan_type == TargetType.EXIF:
            if isinstance(extra_data, bytes):
                report = ExifScanner.extract_exif(extra_data, filename=target)
            else:
                report = ScanReport(
                    scan_id="exif_err",
                    target=target,
                    target_type=TargetType.EXIF,
                    module_name="ExifScanner",
                    error_message="Файл изображения не передан"
                )

        else:
            report = await UsernameScanner.scan_fast(target)

        # Generate HTML Dossier File
        html_content = ReportFormatter.generate_html_dossier(report)
        
        # Save HTML file in a temporary folder
        reports_dir = "/tmp/osint_reports"
        os.makedirs(reports_dir, exist_ok=True)
        html_path = os.path.join(reports_dir, f"osint_report_{report.scan_id}.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return report, html_path

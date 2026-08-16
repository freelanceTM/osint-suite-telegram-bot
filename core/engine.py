"""Scan orchestration.

Audit fixes:
  * A2 — 40-line `if/elif` ladder replaced by a `SCANNERS` registry.
  * A3 — one target-type detector, now correct for IPs ('8.8.8.8' used to be
    DOMAIN), Telegram handles, and nicknames containing dots ('john.doe' used
    to be DOMAIN).
  * A4/A5 — the engine no longer writes HTML to disk on every scan; the dossier
    is rendered on demand by the handler, and there is a single source of truth
    for the file path (core.report_store).
  * Phase 3 — idempotency: an identical (user, target, type) request inside the
    configured window reuses the stored scan instead of re-hammering upstream
    APIs.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

from core.config import get_settings
from core.logging_conf import audit_event, get_logger
from core.models import ScanReport, TargetType
from modules.base import BaseScanner
from modules.domain_scanner import DomainScanner
from modules.email_scanner import EmailScanner
from modules.exif_scanner import ExifScanner
from modules.ghunt_scanner import GHuntScanner
from modules.leak_reputation_scanner import LeakReputationScanner
from modules.phone_scanner import PhoneScanner
from modules.threat_infra_scanner import ThreatInfraScanner
from modules.username_scanner import UsernameScanner

logger = get_logger(__name__)

#: Single registry (audit A2). Adding a scanner = one entry here.
SCANNERS: dict[TargetType, BaseScanner] = {
    TargetType.USERNAME: UsernameScanner(),
    TargetType.EMAIL: EmailScanner(),
    TargetType.LEAK_REPUTATION: LeakReputationScanner(),
    TargetType.DOMAIN: DomainScanner(),
    TargetType.INFRA_IOT: ThreatInfraScanner(),
    TargetType.IP: ThreatInfraScanner(),
    TargetType.PHONE: PhoneScanner(),
    TargetType.GOOGLE: GHuntScanner(),
    TargetType.EXIF: ExifScanner(),
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[\d\s\-()]{7,20}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9](-*[a-zA-Z0-9])*\.)+[a-zA-Z]{2,}\.?$")
_TG_RE = re.compile(r"^(?:@|https?://t\.me/|t\.me/)([A-Za-z0-9_]{4,32})$")

#: `john.doe` is syntactically a domain AND a very common nickname. Deciding by
#: TLD keeps `github.com` a domain while `john.doe` stays a username
#: (audit A3 listed this exact misclassification).
KNOWN_TLDS = frozenset(
    """
    com net org info biz io ai co dev app cloud xyz site online store tech me tv cc ru su
    ua by kz uz de fr uk nl it es pl pt se no fi dk cz sk ch at be ie gr hu ro bg rs hr si
    lt lv ee tr il ae sa in cn jp kr hk tw sg my id th vn ph au nz us ca mx br ar cl pe za
    ng ke eg ma edu gov mil int eu asia mobi name pro travel jobs top club life world site
    space live news blog shop team group agency studio digital systems solutions network
    email link click page wiki fun art design software security expert engineer dog cat
    """.split()
)


class OSINTEngine:
    @classmethod
    def detect_target_type(cls, target: str) -> TargetType:
        """Deterministic detection. Order matters: most specific first."""
        value = (target or "").strip()
        if not value:
            return TargetType.USERNAME

        # Telegram handle / link (TargetType.TELEGRAM was dead code before)
        if _TG_RE.match(value):
            return TargetType.TELEGRAM

        if _EMAIL_RE.match(value):
            return TargetType.EMAIL

        # IP literal (was misclassified as DOMAIN)
        candidate_ip = value.strip("[]")
        try:
            ipaddress.ip_address(candidate_ip)
            return TargetType.IP
        except ValueError:
            pass

        try:
            ipaddress.ip_network(value, strict=False)
            return TargetType.IP
        except ValueError:
            pass

        digits = re.sub(r"[\s\-()]", "", value)
        if value.startswith("+") and _PHONE_RE.match(value) and digits[1:].isdigit():
            return TargetType.PHONE
        if digits.isdigit() and 10 <= len(digits) <= 15:
            return TargetType.PHONE

        if _DOMAIN_RE.match(value):
            tld = value.rstrip(".").rsplit(".", 1)[-1].lower()
            if tld in KNOWN_TLDS:
                return TargetType.DOMAIN
            # Unknown TLD => far more likely a nickname like "john.doe".
            return TargetType.USERNAME

        return TargetType.USERNAME

    @classmethod
    def resolve_scanner(cls, scan_type: TargetType) -> BaseScanner:
        scanner = SCANNERS.get(scan_type)
        if scanner is None:
            logger.warning("No scanner for %s; falling back to username", scan_type)
            return SCANNERS[TargetType.USERNAME]
        return scanner

    @classmethod
    async def run_scan(
        cls,
        target: str,
        scan_type: TargetType | None = None,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        """Execute a scan and return the report. No disk writes here (A4)."""
        if scan_type is None:
            scan_type = cls.detect_target_type(target)

        if scan_type == TargetType.TELEGRAM:
            # A Telegram handle is best served by the username engine.
            handle_match = _TG_RE.match(target.strip())
            if handle_match:
                target = handle_match.group(1)
            scan_type = TargetType.USERNAME

        scanner = cls.resolve_scanner(scan_type)
        started = time.time()

        audit_event(
            "scan_started",
            user_id=owner_id,
            target=target,
            target_type=scan_type.value,
            module=type(scanner).__name__,
            mode=mode,
        )

        try:
            report = await scanner.scan(target, mode=mode, extra_data=extra_data, owner_id=owner_id)
        except ValueError as exc:
            # Validation errors are expected (bad username/email/etc.)
            report = ScanReport(
                target=target,
                target_type=scan_type,
                module_name=type(scanner).__name__,
                owner_id=owner_id,
                error_message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - last line of defence
            logger.exception("Scanner %s crashed on %r", type(scanner).__name__, target)
            report = ScanReport(
                target=target,
                target_type=scan_type,
                module_name=type(scanner).__name__,
                owner_id=owner_id,
                error_message=f"Внутренняя ошибка модуля: {type(exc).__name__}",
            )

        report.owner_id = owner_id
        if not report.execution_time_seconds:
            report.execution_time_seconds = round(time.time() - started, 2)

        audit_event(
            "scan_finished",
            user_id=owner_id,
            scan_id=report.scan_id,
            target=report.target,
            target_type=report.target_type.value,
            module=report.module_name,
            found=report.total_found,
            scanned=report.total_scanned,
            duration_s=report.execution_time_seconds,
            error=report.error_message,
        )
        return report

    @classmethod
    def idempotency_window(cls) -> int:
        return get_settings().idempotency_window_seconds

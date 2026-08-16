"""Google account recon.

Audit fixes (Phase 2.6 and 2.7):
  * The module opened `aiohttp.ClientSession()` and never issued a request —
    the classic imitation marker. `avatar_url` / `maps_contrib_url` were dead
    variables.
  * Validation bug: `if not email.endswith("@gmail.com") and "@" not in email`
    (AND instead of OR) meant effectively no validation at all.
  * Real GHunt requires cookies of an authenticated Google account, which this
    project does not and should not ship. The module is therefore DISABLED by
    default (ENABLE_GHUNT=0): it returns MANUAL_CHECK pivots and states the
    limitation instead of pretending to do recon.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

from core.config import get_settings
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner

logger = get_logger(__name__)


class GHuntScanner(BaseScanner):
    name = "Google Recon"
    target_type = TargetType.GOOGLE

    @staticmethod
    def is_valid_google_email(email: str) -> bool:
        """Fixed logic: must be a syntactically valid address (OR, not AND)."""
        candidate = (email or "").strip().lower()
        if "@" not in candidate or candidate.count("@") != 1:
            return False
        local, _, domain = candidate.partition("@")
        return bool(local) and "." in domain and len(candidate) <= 254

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
        report = self.new_report(email, owner_id, module_name="Google Recon (ручные pivot-ссылки)")

        if not self.is_valid_google_email(email):
            report.error_message = "Укажите корректный Google / Gmail адрес (например target@gmail.com)."
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        settings = get_settings()
        report.add_warning(
            "Автоматический GHunt отключён: он требует cookies авторизованного Google-аккаунта, "
            "которые этот бот намеренно не хранит. Ниже — ссылки для ручной проверки."
        )
        if settings.enable_ghunt:
            report.add_warning(
                "ENABLE_GHUNT=1, но интеграция с GHunt не поставляется в этой версии — "
                "используйте GHunt локально со своими cookies."
            )

        pivots = [
            (
                "Google Calendar (публичный)",
                f"https://calendar.google.com/calendar/u/0/embed?src={quote(email)}",
                "Ручная проверка: открыт ли календарь наружу",
            ),
            (
                "Google Drive (публичные файлы)",
                f"https://drive.google.com/drive/search?q=owner:{quote(email)}",
                "Ручная проверка: требуется вход в аккаунт",
            ),
            (
                "Google Maps (отзывы и фото)",
                "https://www.google.com/maps/contrib/",
                "Ручная проверка: вклад пользователя в Maps (нужен Google ID)",
            ),
            (
                "Epieos (Google ID)",
                f"https://tools.epieos.com/?q={quote(email)}",
                "Ручная проверка: Google ID, привязанные сервисы",
            ),
            (
                "GHunt (локально)",
                "https://github.com/mxrch/GHunt",
                "Запустите GHunt на своей машине с собственными cookies",
            ),
        ]
        for source, url, title in pivots:
            report.add_record(
                ScanRecord(
                    source=source,
                    category="Google Services",
                    url=url,
                    status=RecordStatus.MANUAL_CHECK,
                    title=title,
                )
            )

        # Nothing was verified automatically => zero probed sources, zero findings.
        report.total_scanned = 0
        report.metadata["automated_sources"] = 0
        report.metadata["pivot_links"] = len(pivots)
        report.execution_time_seconds = round(time.time() - started, 2)
        return report

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class TargetType(str, Enum):
    USERNAME = "username"
    EMAIL = "email"
    DOMAIN = "domain"
    IP = "ip"
    PHONE = "phone"
    GOOGLE = "google"
    EXIF = "exif"
    LEAK_REPUTATION = "leak_reputation"
    INFRA_IOT = "infra_iot"
    TELEGRAM = "telegram"


class RecordStatus(str, Enum):
    """Result semantics.

    Audit fix (Phase 2.3): the old code marked generated search URLs as FOUND,
    so `total_found` counted string concatenation as intelligence. FOUND now
    means "verified by a network request". Links you must open yourself are
    EXTERNAL_LINK / MANUAL_CHECK and are excluded from `total_found`.
    """

    FOUND = "found"
    NOT_FOUND = "not_found"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"
    EXTERNAL_LINK = "external_link"  # pivot link, nothing was verified
    MANUAL_CHECK = "manual_check"  # requires human action / credentials
    UNVERIFIED = "unverified"  # heuristic hit, not trustworthy alone


#: Statuses that are counted in `total_found` and rendered as "найдено".
VERIFIED_STATUSES = frozenset({RecordStatus.FOUND})
#: Statuses that represent a failed probe (surfaced to the user, audit S12).
PROBLEM_STATUSES = frozenset({RecordStatus.ERROR, RecordStatus.RATE_LIMITED})
#: Statuses rendered in the "pivot links" section.
LINK_STATUSES = frozenset({RecordStatus.EXTERNAL_LINK, RecordStatus.MANUAL_CHECK})


class ScanRecord(BaseModel):
    source: str
    category: str = "General"
    url: str | None = None
    status: RecordStatus = RecordStatus.FOUND
    title: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    http_status: int | None = None
    response_time_ms: float | None = None
    #: Confidence of a FOUND/UNVERIFIED hit: "high" (API-verified) or "low" (heuristic).
    confidence: str | None = None
    timestamp: datetime = Field(default_factory=utcnow)


class ScanReport(BaseModel):
    #: Unpredictable identifier (audit S1/S2: was `f"usr_fast_{int(time.time())}"`).
    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    #: Telegram user who requested the scan; enforced on report download.
    owner_id: int | None = None
    target: str
    target_type: TargetType
    module_name: str
    start_time: datetime = Field(default_factory=utcnow)
    execution_time_seconds: float = 0.0
    #: Number of sources actually probed. Never hardcoded (audit Phase 2.8).
    total_scanned: int = 0
    total_found: int = 0
    records: list[ScanRecord] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    #: Human-readable degradation notices, e.g. "Sherlock недоступен".
    warnings: list[str] = Field(default_factory=list)

    def add_record(self, record: ScanRecord) -> None:
        self.records.append(record)
        if record.status in VERIFIED_STATUSES:
            self.total_found += 1

    def add_warning(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def get_found_records(self) -> list[ScanRecord]:
        return [r for r in self.records if r.status in VERIFIED_STATUSES]

    def get_link_records(self) -> list[ScanRecord]:
        return [r for r in self.records if r.status in LINK_STATUSES]

    def get_problem_records(self) -> list[ScanRecord]:
        return [r for r in self.records if r.status in PROBLEM_STATUSES]

    def get_unverified_records(self) -> list[ScanRecord]:
        return [r for r in self.records if r.status == RecordStatus.UNVERIFIED]

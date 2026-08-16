from enum import Enum
from typing import List, Dict, Any, Optional
from datetime import datetime
from pydantic import BaseModel, Field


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
    FOUND = "found"
    NOT_FOUND = "not_found"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"


class ScanRecord(BaseModel):
    source: str
    category: str = "General"
    url: Optional[str] = None
    status: RecordStatus = RecordStatus.FOUND
    title: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    http_status: Optional[int] = None
    response_time_ms: Optional[float] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ScanReport(BaseModel):
    scan_id: str
    target: str
    target_type: TargetType
    module_name: str
    start_time: datetime = Field(default_factory=datetime.utcnow)
    execution_time_seconds: float = 0.0
    total_scanned: int = 0
    total_found: int = 0
    records: List[ScanRecord] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None

    def add_record(self, record: ScanRecord):
        self.records.append(record)
        if record.status == RecordStatus.FOUND:
            self.total_found += 1

    def get_found_records(self) -> List[ScanRecord]:
        return [r for r in self.records if r.status == RecordStatus.FOUND]

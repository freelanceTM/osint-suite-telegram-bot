"""Common scanner contract (audit A1/A2: modules had drifting signatures)."""

from __future__ import annotations

import abc
from typing import Any

from core.models import ScanReport, TargetType


class BaseScanner(abc.ABC):
    """Every scanner is async, takes a target string and returns a ScanReport."""

    #: Human-readable module name shown in reports.
    name: str = "Scanner"
    #: Which target type this scanner serves.
    target_type: TargetType

    @abc.abstractmethod
    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        """Run the scan. Must never raise for expected failures — put them in the report."""
        raise NotImplementedError

    def new_report(self, target: str, owner_id: int | None = None, module_name: str | None = None) -> ScanReport:
        return ScanReport(
            target=target,
            target_type=self.target_type,
            module_name=module_name or self.name,
            owner_id=owner_id,
        )

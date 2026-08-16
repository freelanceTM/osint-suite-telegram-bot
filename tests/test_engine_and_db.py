"""Engine, detection, persistence and idempotency tests."""

from __future__ import annotations

import asyncio

import pytest

from core.engine import OSINTEngine
from core.models import TargetType


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("8.8.8.8", TargetType.IP),
        ("1.1.1.1", TargetType.IP),
        ("2001:4860:4860::8888", TargetType.IP),
        ("10.0.0.0/8", TargetType.IP),
        ("github.com", TargetType.DOMAIN),
        ("sub.example.co.uk", TargetType.DOMAIN),
        ("telegram.org", TargetType.DOMAIN),
        ("john.doe", TargetType.USERNAME),
        ("mary.jane", TargetType.USERNAME),
        ("durov", TargetType.USERNAME),
        ("a@b.com", TargetType.EMAIL),
        ("user@host", TargetType.USERNAME),
        ("+79991234567", TargetType.PHONE),
        ("12025550123", TargetType.PHONE),
        ("+1 202 555 0123", TargetType.PHONE),
        ("@durov", TargetType.TELEGRAM),
        ("https://t.me/durov", TargetType.TELEGRAM),
        ("../../etc/passwd", TargetType.USERNAME),
        ("```evil", TargetType.USERNAME),
        ("", TargetType.USERNAME),
    ],
)
def test_detect_target_type_edge_cases(target: str, expected: TargetType):
    assert OSINTEngine.detect_target_type(target) is expected


def test_every_target_type_has_a_scanner():
    from core.engine import SCANNERS

    handled = set(SCANNERS)
    # TELEGRAM is normalised to USERNAME inside run_scan.
    for target_type in TargetType:
        assert target_type in handled or target_type is TargetType.TELEGRAM


async def test_engine_returns_report_not_tuple():
    """A4/A5: the engine no longer writes files or returns a stale path."""
    report = await OSINTEngine.run_scan("+12025550123", scan_type=TargetType.PHONE, owner_id=7)
    assert hasattr(report, "scan_id")
    assert report.owner_id == 7


async def test_scanner_exception_becomes_error_report(monkeypatch: pytest.MonkeyPatch):
    from core.engine import SCANNERS

    class Boom:
        async def scan(self, *a, **k):
            raise RuntimeError("upstream exploded")

    monkeypatch.setitem(SCANNERS, TargetType.PHONE, Boom())
    report = await OSINTEngine.run_scan("+12025550123", scan_type=TargetType.PHONE, owner_id=1)
    assert report.error_message
    assert "RuntimeError" in report.error_message


async def test_invalid_username_is_reported_not_raised():
    report = await OSINTEngine.run_scan("bad user name", scan_type=TargetType.USERNAME, owner_id=1)
    assert report.error_message


# --------------------------------------------------------------------- database
async def test_scan_is_persisted_and_indexed(database):
    from core.models import RecordStatus, ScanRecord, ScanReport

    report = ScanReport(target="github.com", target_type=TargetType.DOMAIN, module_name="m", total_scanned=5)
    report.add_record(ScanRecord(source="A", status=RecordStatus.FOUND))
    await database.upsert_user(42, "bob")
    await database.record_scan(report, 42)

    assert await database.count_user_scans(42) == 1
    scans = await database.get_user_scans(42)
    assert scans[0].target == "github.com"


async def test_idempotency_window(database):
    from core.models import ScanReport

    report = ScanReport(target="example.com", target_type=TargetType.DOMAIN, module_name="m")
    await database.upsert_user(1, "u")
    await database.record_scan(report, 1)

    assert await database.find_recent_scan(1, "example.com", "domain", 300) is not None
    assert await database.find_recent_scan(1, "example.com", "domain", 0) is None
    assert await database.find_recent_scan(2, "example.com", "domain", 300) is None
    assert await database.find_recent_scan(1, "other.com", "domain", 300) is None


async def test_delete_user_data_is_complete(database):
    from core.models import RecordStatus, ScanRecord, ScanReport

    report = ScanReport(target="t", target_type=TargetType.DOMAIN, module_name="m")
    report.add_record(ScanRecord(source="A", status=RecordStatus.FOUND))
    await database.upsert_user(9, "erase-me")
    await database.record_scan(report, 9)

    result = await database.delete_user_data(9)
    assert result["scans"] == 1
    assert result["results"] == 1
    assert await database.count_user_scans(9) == 0


async def test_concurrent_scans_persist_without_collision(database):
    from core.models import ScanReport

    await database.upsert_user(5, "u")
    reports = [ScanReport(target=f"t{i}", target_type=TargetType.USERNAME, module_name="m") for i in range(10)]
    await asyncio.gather(*(database.record_scan(r, 5) for r in reports))
    assert await database.count_user_scans(5) == 10


# ----------------------------------------------------------------------- cache
async def test_cache_roundtrip_and_expiry():
    from core.cache import cache_get, cache_set

    await cache_set("k", {"v": 1}, ttl=60)
    assert await cache_get("k") == {"v": 1}
    await cache_set("short", "x", ttl=0)
    await asyncio.sleep(0.05)
    assert await cache_get("short") is None

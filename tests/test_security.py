"""Regression tests for the Critical/High findings of the audit."""

from __future__ import annotations

import datetime as _dt
import time
import uuid

import pytest

from core import report_store
from core.netguard import SSRFError, is_safe_link, validate_public_host
from core.report_store import ReportAccessDenied, ReportNotFound


# --------------------------------------------------------------- S1/S2 (IDOR)
def test_owner_can_read_own_report():
    scan_id = uuid.uuid4().hex
    report_store.save_report(scan_id, owner_id=111, target="a@b.com", html="<html>secret</html>")
    stored = report_store.load_report(scan_id, 111)
    assert stored.owner_id == 111
    assert stored.target == "a@b.com"


def test_other_user_cannot_read_report_idor():
    """The exact attack from the audit: user B pulls user A's dossier."""
    scan_id = uuid.uuid4().hex
    report_store.save_report(scan_id, owner_id=111, target="victim@mail.com", html="<html>secret</html>")
    with pytest.raises(ReportAccessDenied):
        report_store.load_report(scan_id, 222)


def test_legacy_predictable_ids_are_not_resolvable():
    """Old ids were `usr_fast_<unix_ts>` and brute-forceable."""
    for guess in (f"usr_fast_{int(time.time())}", "leak_1786879187", "dom_1786879185"):
        with pytest.raises(ReportNotFound):
            report_store.load_report(guess, 999)


def test_path_traversal_in_scan_id_rejected():
    for evil in ("../../etc/passwd", "..%2Fetc", "a/b", "x.meta"):
        with pytest.raises(ReportNotFound):
            report_store.load_report(evil, 1)


def test_scan_ids_are_unpredictable_and_unique():
    from core.models import ScanReport, TargetType

    ids = {ScanReport(target="t", target_type=TargetType.USERNAME, module_name="m").scan_id for _ in range(500)}
    assert len(ids) == 500
    assert all(len(i) == 32 for i in ids)


def test_concurrent_scans_same_second_do_not_collide():
    """Audit S2: one-second granularity made two users share a file."""
    from core.models import ScanReport, TargetType

    a = ScanReport(target="x", target_type=TargetType.USERNAME, module_name="m", owner_id=1)
    b = ScanReport(target="x", target_type=TargetType.USERNAME, module_name="m", owner_id=2)
    assert a.scan_id != b.scan_id

    report_store.save_report(a.scan_id, 1, "x", "<html>A</html>")
    report_store.save_report(b.scan_id, 2, "x", "<html>B</html>")
    assert "A" in report_store.load_report(a.scan_id, 1).path.read_text()
    assert "B" in report_store.load_report(b.scan_id, 2).path.read_text()


# ------------------------------------------------------------------- S9 (TTL)
def test_report_permissions_are_0600():
    scan_id = uuid.uuid4().hex
    path = report_store.save_report(scan_id, 1, "t", "<html></html>")
    assert oct(path.stat().st_mode)[-3:] == "600"


def test_expired_report_is_purged(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("REPORT_TTL_SECONDS", "0.0001".split(".")[0] or "1")
    monkeypatch.setenv("REPORT_TTL_SECONDS", "1")
    from core.config import reload_settings

    reload_settings()

    scan_id = uuid.uuid4().hex
    report_store.save_report(scan_id, 1, "t", "<html></html>")
    time.sleep(1.2)
    with pytest.raises(ReportNotFound):
        report_store.load_report(scan_id, 1)


def test_purge_user_removes_only_that_user():
    a, b = uuid.uuid4().hex, uuid.uuid4().hex
    report_store.save_report(a, 1, "t", "<i>1</i>")
    report_store.save_report(b, 2, "t", "<i>2</i>")
    assert report_store.purge_user(1) == 1
    with pytest.raises(ReportNotFound):
        report_store.load_report(a, 1)
    assert report_store.load_report(b, 2).owner_id == 2


# ------------------------------------------------------------------- S3 (SSRF)
@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "localhost",
        "169.254.169.254",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "100.64.1.1",
        "0.0.0.0",
        "::1",
        "metadata.google.internal",
    ],
)
def test_ssrf_guard_blocks_internal_targets(target: str):
    """No DNS needed: literals and the hostname blocklist are resolved offline."""
    with pytest.raises(SSRFError):
        validate_public_host(target)


@pytest.mark.network
@pytest.mark.parametrize("target", ["2130706433", "localtest.me"])
def test_ssrf_guard_blocks_dns_rebinding_style_targets(target: str):
    """Decimal-IP and public names that resolve to 127.0.0.1 (needs a resolver)."""
    with pytest.raises(SSRFError):
        validate_public_host(target)


@pytest.mark.network
def test_ssrf_guard_allows_public_ip():
    assert validate_public_host("8.8.8.8").addresses == ("8.8.8.8",)


async def test_domain_scanner_refuses_internal_target():
    from modules.domain_scanner import DomainScanner

    report = await DomainScanner().scan("127.0.0.1")
    assert report.error_message
    assert report.records == []


async def test_infra_scanner_refuses_internal_target():
    from modules.threat_infra_scanner import ThreatInfraScanner

    report = await ThreatInfraScanner().scan("169.254.169.254")
    assert report.error_message
    assert report.total_found == 0


# -------------------------------------------------------------- S10/S13 (XSS)
@pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/html,<script>", "tg://resolve", "file:///etc"])
def test_dangerous_schemes_are_not_links(url: str):
    assert is_safe_link(url) is False


def test_telegram_output_escapes_user_input():
    from core.formatters import ReportFormatter
    from core.models import RecordStatus, ScanRecord, ScanReport, TargetType

    report = ScanReport(target="<script>alert(1)</script>", target_type=TargetType.USERNAME, module_name="m")
    report.add_record(
        ScanRecord(source="<b>evil</b>", title="a*b_c`d", url="javascript:alert(1)", status=RecordStatus.FOUND)
    )
    text = ReportFormatter.format_telegram_html(report)
    assert "<script>" not in text
    assert "&lt;script&gt;" in text
    assert 'href="javascript' not in text


def test_telegram_message_never_exceeds_limit():
    from core.formatters import TELEGRAM_LIMIT, ReportFormatter
    from core.models import RecordStatus, ScanRecord, ScanReport, TargetType

    report = ScanReport(target="x" * 200, target_type=TargetType.DOMAIN, module_name="m")
    for i in range(200):
        report.add_record(
            ScanRecord(source=f"src{i}" * 20, title="t" * 4000, status=RecordStatus.FOUND, url="https://a.com")
        )
    assert len(ReportFormatter.format_telegram_html(report)) <= TELEGRAM_LIMIT


# ---------------------------------------------------------------- S14 (images)
def test_oversized_image_rejected():
    from modules.exif_scanner import ExifScanner

    report = ExifScanner().extract_exif(b"\xff\xd8" + b"x" * (13 * 1024 * 1024), "big.jpg")
    assert "слишком большой" in (report.error_message or "")


def test_decompression_bomb_rejected(monkeypatch: pytest.MonkeyPatch):
    import io

    from PIL import Image

    monkeypatch.setenv("MAX_IMAGE_PIXELS", "1000")
    from core.config import reload_settings

    reload_settings()

    buf = io.BytesIO()
    Image.new("RGB", (2000, 2000), "red").save(buf, format="PNG")
    from modules.exif_scanner import ExifScanner

    report = ExifScanner().extract_exif(buf.getvalue(), "bomb.png")
    assert "decompression bomb" in (report.error_message or "")


# ------------------------------------------------------------------ S6 (access)
async def test_access_middleware_blocks_unlisted_user(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("OPEN_ACCESS", "0")
    monkeypatch.setenv("ALLOWED_USER_IDS", "111")
    from core.config import reload_settings

    reload_settings()

    from unittest.mock import AsyncMock

    from aiogram.types import Chat, Message, User

    from bot.middlewares import AccessMiddleware

    message = Message(
        message_id=1,
        date=_dt.datetime.now(_dt.UTC),
        chat=Chat(id=222, type="private"),
        from_user=User(id=222, is_bot=False, first_name="Mallory", username="mallory"),
        text="/start",
    ).as_(None)
    answer = AsyncMock()
    monkeypatch.setattr(Message, "answer", answer, raising=False)

    called = False

    async def handler(event, data):
        nonlocal called
        called = True

    await AccessMiddleware()(handler, message, {})
    assert called is False
    answer.assert_awaited_once()
    sent = " ".join(str(a) for a in answer.await_args.args)
    assert "Доступ запрещён" in sent


async def test_throttling_blocks_after_limit(monkeypatch: pytest.MonkeyPatch):
    from unittest.mock import AsyncMock

    from aiogram.types import Chat, Message, User

    from bot.middlewares import ThrottlingMiddleware

    message = Message(
        message_id=1,
        date=_dt.datetime.now(_dt.UTC),
        chat=Chat(id=1, type="private"),
        from_user=User(id=1, is_bot=False, first_name="U", username="u"),
        text="/user x",
    ).as_(None)
    answer = AsyncMock()
    monkeypatch.setattr(Message, "answer", answer, raising=False)

    middleware = ThrottlingMiddleware(limit_per_minute=3)
    calls = 0

    async def handler(event, data):
        nonlocal calls
        calls += 1

    for _ in range(5):
        await middleware(handler, message, {})

    assert calls == 3, "only 3 of 5 requests may pass"
    assert answer.await_count == 2
    sent = " ".join(str(a) for a in answer.await_args.args)
    assert "Слишком много запросов" in sent

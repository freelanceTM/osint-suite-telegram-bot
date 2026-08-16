"""Scanner behaviour tests — fully mocked, no internet required.

These cover exactly what the audit found broken and untested:
false positives, Sherlock's `--json` bug, holehe's `--csv` bug,
hardcoded counters and fake "found" statuses.
"""

from __future__ import annotations

import pytest

from core.http import close_session
from core.models import RecordStatus
from tests.http_mock import MockSession, install


@pytest.fixture(autouse=True)
async def _close_http():
    yield
    await close_session()


# ------------------------------------------------------- false positives (2.4)
async def test_nonexistent_username_produces_zero_findings(monkeypatch: pytest.MonkeyPatch):
    """Audit: 'zzqx9v7kkq3nonexistentuser1234' returned 5 fake profiles."""
    from modules.username_scanner import VERIFIED_SITES, UsernameScanner

    nick = "zzqx9v7kkq3nonexistentuser1234"
    session = MockSession()
    for site in VERIFIED_SITES:
        url = site["check"].format(u=nick)
        if site["method"] == "absence_text":
            # The old code's trap: HTTP 200 with a "profile not found" body.
            session.get_route(
                url,
                status=200,
                body=(
                    "If you have <strong>Telegram</strong>, you can contact "
                    "The specified profile could not be found "
                    "Not Found (#404)"
                ),
            )
        else:
            session.get_route(url, status=404, body="not found")
    install(monkeypatch, session)
    report = await UsernameScanner().scan_fast(nick)

    assert report.total_found == 0, [r.source for r in report.get_found_records()]


async def test_spa_sites_are_pivots_not_findings():
    """Twitch/TikTok/etc must never be reported as verified hits."""
    from modules.username_scanner import PIVOT_SITES, VERIFIED_SITES

    verified_names = {s["name"] for s in VERIFIED_SITES}
    pivot_names = {s["name"] for s in PIVOT_SITES}
    for spa in ("Twitch", "TikTok", "Pinterest", "Spotify", "Replit", "Twitter / X", "VKontakte", "Medium"):
        assert spa in pivot_names
        assert spa not in verified_names


async def test_existing_username_is_found_via_api(monkeypatch: pytest.MonkeyPatch):
    from modules.username_scanner import VERIFIED_SITES, UsernameScanner

    nick = "torvalds"
    session = MockSession()
    for site in VERIFIED_SITES:
        url = site["check"].format(u=nick)
        if site["name"] == "GitHub":
            session.get_route(url, status=200, payload={"name": "Linus", "public_repos": 7})
        else:
            session.get_route(url, status=404)
    install(monkeypatch, session)
    report = await UsernameScanner().scan_fast(nick)

    found = {r.source for r in report.get_found_records()}
    assert "GitHub" in found
    assert report.total_scanned == len(VERIFIED_SITES)


async def test_rate_limited_source_is_not_silently_ignored(monkeypatch: pytest.MonkeyPatch):
    """S12: 429 used to be indistinguishable from 'not found'."""
    from modules.username_scanner import VERIFIED_SITES, UsernameScanner

    nick = "someone"
    session = MockSession().set_default(status=429)
    install(monkeypatch, session)
    report = await UsernameScanner().scan_fast(nick)

    assert report.total_found == 0
    assert all(r.status == RecordStatus.RATE_LIMITED for r in report.get_problem_records())
    assert len(report.get_problem_records()) == len(VERIFIED_SITES)


@pytest.mark.parametrize("bad", ["", "   ", "a" * 65, "user name", "evil;rm -rf /", "../../etc"])
async def test_username_validation_rejects_bad_input(bad: str):
    from modules.username_scanner import UsernameScanner

    with pytest.raises(ValueError):
        UsernameScanner.validate_username(bad)


def test_unicode_username_is_preserved_not_mangled():
    """Audit: clean_username('иван') -> '' -> scanning root URLs."""
    from modules.username_scanner import UsernameScanner

    assert UsernameScanner.validate_username("иван") == "иван"
    assert UsernameScanner.validate_username("@durov") == "durov"


# ------------------------------------------------------------- Sherlock (2.1)
async def test_sherlock_uses_output_flag_not_json(monkeypatch: pytest.MonkeyPatch):
    """`--json` is an INPUT flag in Sherlock >= 0.15 and produced no results."""
    from modules.username_scanner import UsernameScanner

    captured: dict[str, list[str]] = {}

    class FakeProc:
        returncode = 0

        async def communicate(self):
            out_path = captured["cmd"][captured["cmd"].index("--output") + 1]
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write("[+] GitHub: https://github.com/torvalds\n[+] Reddit: https://reddit.com/user/torvalds\n")
            return b"", b""

    async def fake_exec(*cmd, **kwargs):
        captured["cmd"] = list(cmd)
        return FakeProc()

    monkeypatch.setattr("modules.username_scanner.shutil.which", lambda _: "/usr/bin/sherlock")
    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

    report = await UsernameScanner().scan_sherlock("torvalds")

    assert "--output" in captured["cmd"]
    assert "--json" not in captured["cmd"]
    assert report.total_found == 2
    assert report.total_scanned == 2


async def test_sherlock_missing_binary_warns_user(monkeypatch: pytest.MonkeyPatch):
    """Audit: the module silently renamed itself and pretended to be Sherlock."""
    from modules.username_scanner import UsernameScanner

    monkeypatch.setattr("modules.username_scanner.shutil.which", lambda _: None)
    install(monkeypatch, MockSession().set_default(status=404))
    report = await UsernameScanner().scan_sherlock("torvalds")

    assert report.warnings, "fallback must be announced"
    assert "Sherlock" in report.warnings[0]
    assert "fallback" in report.module_name.lower()


async def test_sherlock_nonzero_exit_falls_back_with_warning(monkeypatch: pytest.MonkeyPatch):
    from modules.username_scanner import UsernameScanner

    class FailingProc:
        returncode = 2

        async def communicate(self):
            return b"", b"boom"

    async def fake_exec(*cmd, **kwargs):
        return FailingProc()

    monkeypatch.setattr("modules.username_scanner.shutil.which", lambda _: "/usr/bin/sherlock")
    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

    install(monkeypatch, MockSession().set_default(status=404))
    report = await UsernameScanner().scan_sherlock("x")

    assert any("код 2" in w for w in report.warnings)


# --------------------------------------------------------------- holehe (2.2)
async def test_holehe_runs_in_isolated_cwd_and_parses_by_column(monkeypatch: pytest.MonkeyPatch):
    """`-C` takes no path; the CSV lands in cwd. `exists` is column 6, not 4."""
    from modules.email_scanner import EmailScanner

    captured: dict[str, object] = {}

    class FakeProc:
        returncode = 1  # holehe exits 1 even on success — verified empirically

        async def communicate(self):
            import os

            path = os.path.join(captured["cwd"], "holehe_1_test@x.com_results.csv")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    "name,domain,method,frequent_rate_limit,rateLimit,exists,emailrecovery,phoneNumber,others\n"
                )
                handle.write("twitter,twitter.com,register,False,False,True,,,\n")
                handle.write("adobe,adobe.com,password recovery,False,True,False,,,\n")
                handle.write("spotify,spotify.com,register,False,False,False,,,\n")
            return b"", b""

    async def fake_exec(*cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["cwd"] = kwargs["cwd"]
        return FakeProc()

    monkeypatch.setattr("modules.email_scanner.shutil.which", lambda _: "/usr/bin/holehe")
    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

    outcome = await EmailScanner.run_holehe_cli("test@x.com")

    assert "-C" in captured["cmd"]
    assert not any(str(c).endswith(".csv") for c in captured["cmd"]), "path must not be passed to -C"
    assert outcome["error"] is None
    assert [r.source for r in outcome["records"]] == ["twitter"]
    assert outcome["checked"] == 3
    assert outcome["rate_limited"] == 1


async def test_holehe_missing_binary_is_reported(monkeypatch: pytest.MonkeyPatch):
    from modules.email_scanner import EmailScanner

    monkeypatch.setattr("modules.email_scanner.shutil.which", lambda _: None)
    outcome = await EmailScanner.run_holehe_cli("a@b.com")
    assert outcome["error"]
    assert outcome["records"] == []


# ------------------------------------------------- fake findings removed (2.3)
async def test_leak_scanner_links_are_not_counted_as_findings(monkeypatch: pytest.MonkeyPatch):
    """Audit: 6 f-strings were reported as 'Найдено: 6 из 8'."""
    from modules.leak_reputation_scanner import LeakReputationScanner

    # The scanner correctly percent-encodes the address (nobody%40example.com).
    session = MockSession().get_route(
        "https://emailrep.io/",
        status=200,
        payload={"reputation": "none", "suspicious": False, "details": {}},
    )
    install(monkeypatch, session)
    report = await LeakReputationScanner().scan("nobody@example.com")

    assert report.total_found == 0
    assert len(report.get_link_records()) >= 5
    for rec in report.get_link_records():
        assert rec.status in (RecordStatus.EXTERNAL_LINK, RecordStatus.MANUAL_CHECK)


async def test_infra_scanner_queries_shodan_and_marks_pivots(monkeypatch: pytest.MonkeyPatch):
    from modules.threat_infra_scanner import ThreatInfraScanner

    session = MockSession().get_route(
        "https://internetdb.shodan.io/1.1.1.1",
        status=200,
        payload={"ports": [53, 443], "vulns": ["CVE-2021-1234"], "hostnames": ["one.one.one.one"], "cpes": []},
    )
    install(monkeypatch, session)
    report = await ThreatInfraScanner().scan("1.1.1.1")

    assert report.total_found >= 1
    assert report.execution_time_seconds >= 0
    assert any("CVE" in (r.title or "") for r in report.get_found_records())
    assert all(r.status in (RecordStatus.EXTERNAL_LINK, RecordStatus.MANUAL_CHECK) for r in report.get_link_records())


async def test_ghunt_does_not_fake_results():
    from modules.ghunt_scanner import GHuntScanner

    report = await GHuntScanner().scan("target@gmail.com")
    assert report.total_found == 0
    assert report.total_scanned == 0
    assert report.warnings
    assert all(r.status == RecordStatus.MANUAL_CHECK for r in report.records)


@pytest.mark.parametrize(
    ("email", "valid"),
    [("a@gmail.com", True), ("x@y.co", True), ("notanemail", False), ("@gmail.com", False), ("a@b", False)],
)
def test_ghunt_email_validation_fixed(email: str, valid: bool):
    """Audit 2.7: `and` instead of `or` meant no validation at all."""
    from modules.ghunt_scanner import GHuntScanner

    assert GHuntScanner.is_valid_google_email(email) is valid


# ------------------------------------------------------- hardcoded counts (2.8)
async def test_counters_reflect_reality_not_constants(monkeypatch: pytest.MonkeyPatch):
    from modules.username_scanner import VERIFIED_SITES, UsernameScanner

    install(monkeypatch, MockSession().set_default(status=404))
    report = await UsernameScanner().scan_fast("nick")

    assert report.total_scanned == len(VERIFIED_SITES) != 400


async def test_phone_scanner_counts_and_link_status():
    from modules.phone_scanner import PhoneScanner

    report = await PhoneScanner().scan("+12025550123")
    assert report.total_scanned == 3
    messenger = [r for r in report.records if r.category == "Messenger Links"]
    assert messenger and all(r.status == RecordStatus.EXTERNAL_LINK for r in messenger)


def test_exif_without_metadata_reports_honestly():
    import io

    from PIL import Image

    from modules.exif_scanner import ExifScanner

    buf = io.BytesIO()
    Image.new("RGB", (100, 100), "blue").save(buf, format="JPEG")
    report = ExifScanner().extract_exif(buf.getvalue(), "photo.jpg")

    assert report.metadata["exif_present"] is False
    assert any("Telegram" in w for w in report.warnings)
    assert all(r.status == RecordStatus.EXTERNAL_LINK for r in report.get_link_records())

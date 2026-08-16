"""Ownership-aware, TTL-purged report storage.

Audit fixes:
  * S1 (Critical) — `get_html_<scan_id>` had no owner check and the id was
    `prefix_<unix_ts>`, i.e. brute-forceable => any user could pull anyone's
    dossier. Ownership is now recorded and enforced.
  * S2 (Critical) — one-second id granularity meant two concurrent scans shared
    a filename and users received each other's reports. Ids are uuid4 and
    writes are atomic (tmp file + os.replace).
  * S9 (Medium) — files lived forever with default permissions; now 0600 and
    TTL-purged.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from core.config import get_settings
from core.logging_conf import get_logger

logger = get_logger(__name__)

_META_SUFFIX = ".meta.json"
_HTML_SUFFIX = ".html"


class ReportAccessDenied(PermissionError):
    """Raised when a user requests a report they do not own."""


class ReportNotFound(FileNotFoundError):
    """Raised when a report is missing or expired."""


@dataclass(frozen=True)
class StoredReport:
    scan_id: str
    owner_id: int
    target: str
    created_at: float
    path: Path


def _report_dir() -> Path:
    path = get_settings().report_dir
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:  # pragma: no cover - platform dependent
        logger.debug("Cannot chmod report dir %s", path)
    return path


def _paths(scan_id: str) -> tuple[Path, Path]:
    safe_id = "".join(ch for ch in scan_id if ch.isalnum() or ch in {"-", "_"})
    if not safe_id or safe_id != scan_id:
        raise ReportNotFound(f"Некорректный идентификатор отчёта: {scan_id!r}")
    base = _report_dir()
    return base / f"{safe_id}{_HTML_SUFFIX}", base / f"{safe_id}{_META_SUFFIX}"


def _atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)  # atomic within the same filesystem
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def save_report(scan_id: str, owner_id: int, target: str, html: str) -> Path:
    html_path, meta_path = _paths(scan_id)
    _atomic_write(html_path, html)
    meta = {"scan_id": scan_id, "owner_id": int(owner_id), "target": target, "created_at": time.time()}
    _atomic_write(meta_path, json.dumps(meta, ensure_ascii=False))
    logger.debug("Stored report %s for owner %s", scan_id, owner_id)
    return html_path


def load_report(scan_id: str, requester_id: int) -> StoredReport:
    """Return the report only if `requester_id` owns it and it has not expired."""
    html_path, meta_path = _paths(scan_id)

    if not meta_path.exists() or not html_path.exists():
        raise ReportNotFound(f"Отчёт {scan_id} не найден или срок хранения истёк")

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportNotFound(f"Повреждены метаданные отчёта {scan_id}") from exc

    ttl = get_settings().report_ttl_seconds
    created_at = float(meta.get("created_at", 0))
    if ttl > 0 and (time.time() - created_at) > ttl:
        purge(scan_id)
        raise ReportNotFound(f"Срок хранения отчёта {scan_id} истёк")

    owner_id = int(meta.get("owner_id", -1))
    if owner_id != int(requester_id):
        # Deliberately identical message to "not found" at the UI layer so the
        # handler cannot be used as an existence oracle.
        raise ReportAccessDenied(f"Пользователь {requester_id} не является владельцем отчёта {scan_id}")

    return StoredReport(
        scan_id=scan_id,
        owner_id=owner_id,
        target=str(meta.get("target", "")),
        created_at=created_at,
        path=html_path,
    )


def purge(scan_id: str) -> None:
    try:
        html_path, meta_path = _paths(scan_id)
    except ReportNotFound:
        return
    for path in (html_path, meta_path):
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:  # pragma: no cover
            logger.warning("Cannot delete %s: %s", path, exc)


def purge_expired(now: float | None = None) -> int:
    """Delete reports older than REPORT_TTL_SECONDS. Returns how many were removed."""
    settings = get_settings()
    ttl = settings.report_ttl_seconds
    if ttl <= 0:
        return 0
    now = now if now is not None else time.time()
    removed = 0
    for meta_path in _report_dir().glob(f"*{_META_SUFFIX}"):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            created_at = float(meta.get("created_at", 0))
        except (OSError, json.JSONDecodeError, ValueError):
            meta_path.unlink(missing_ok=True)
            removed += 1
            continue
        if (now - created_at) > ttl:
            purge(str(meta.get("scan_id", meta_path.name.replace(_META_SUFFIX, ""))))
            removed += 1
    if removed:
        logger.info("Purged %d expired report(s)", removed)
    return removed


def purge_user(owner_id: int) -> int:
    """GDPR Art. 17 / 152-ФЗ: delete every report belonging to a user."""
    removed = 0
    for meta_path in _report_dir().glob(f"*{_META_SUFFIX}"):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if int(meta.get("owner_id", -1)) == int(owner_id):
            purge(str(meta.get("scan_id", meta_path.name.replace(_META_SUFFIX, ""))))
            removed += 1
    return removed

"""Logging + audit trail.

Audit fixes:
  * S12 — modules had ~12 bare `except: pass`; they now log through these helpers.
  * S15 — every scan is written to a structured audit log
          (user_id, target, module, timestamp), required because the bot
          processes third parties' personal data.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.config import get_settings

_CONFIGURED = False
AUDIT_LOGGER_NAME = "osint.audit"


def setup_logging() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return

    settings = get_settings()
    level = getattr(logging, settings.log_level, logging.INFO)

    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)

    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root.addHandler(stream)

    # Audit logger: JSON lines, never propagated into the noisy root stream twice.
    audit = logging.getLogger(AUDIT_LOGGER_NAME)
    audit.setLevel(logging.INFO)
    audit.propagate = False
    for handler in list(audit.handlers):
        audit.removeHandler(handler)

    audit_formatter = logging.Formatter("%(message)s")
    if settings.audit_log_path:
        path = Path(settings.audit_log_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(path, encoding="utf-8")
            file_handler.setFormatter(audit_formatter)
            audit.addHandler(file_handler)
        except OSError as exc:  # pragma: no cover - filesystem dependent
            logging.getLogger(__name__).warning("Cannot open audit log %s: %s", path, exc)

    audit_stream = logging.StreamHandler(sys.stdout)
    audit_stream.setFormatter(audit_formatter)
    audit.addHandler(audit_stream)

    logging.getLogger("aiogram.event").setLevel(logging.WARNING)
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def audit_event(event: str, **fields: Any) -> None:
    """Emit one structured JSON audit record."""
    payload: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "event": event,
    }
    payload.update(fields)
    logging.getLogger(AUDIT_LOGGER_NAME).info(json.dumps(payload, ensure_ascii=False, sort_keys=True))

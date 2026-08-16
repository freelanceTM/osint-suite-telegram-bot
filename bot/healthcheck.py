"""Container healthcheck: verifies imports, config and storage are usable."""

from __future__ import annotations

import sys


def main() -> int:
    try:
        from core.config import get_settings
        from core.report_store import purge_expired

        settings = get_settings()
        if not settings.token_is_configured:
            print("BOT_TOKEN missing")
            return 1
        purge_expired()
        print("ok")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"healthcheck failed: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

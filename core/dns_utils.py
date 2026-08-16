"""Shared DNS helpers (audit A7: DNS logic was duplicated in email_scanner and
domain_scanner with different timeouts and different TXT handling).

Results are cached (Phase 3) and every failure is logged rather than swallowed.
"""

from __future__ import annotations

import asyncio
from typing import Any

import dns.resolver

from core.cache import cache_get, cache_set
from core.config import get_settings
from core.logging_conf import get_logger

logger = get_logger(__name__)

DEFAULT_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA")


def _resolve_sync(domain: str, record_types: tuple[str, ...], lifetime: float) -> dict[str, Any]:
    out: dict[str, Any] = {"records": {}, "errors": {}}
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=lifetime)
            if rtype == "MX":
                out["records"][rtype] = [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in answers]
            elif rtype == "TXT":
                out["records"][rtype] = [
                    "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings)
                    for r in answers
                ]
            else:
                out["records"][rtype] = [str(r).rstrip(".") for r in answers]
        except dns.resolver.NXDOMAIN:
            out["records"][rtype] = []
            out["errors"][rtype] = "NXDOMAIN"
        except dns.resolver.NoAnswer:
            out["records"][rtype] = []
        except dns.resolver.NoNameservers as exc:
            out["records"][rtype] = []
            out["errors"][rtype] = f"NoNameservers: {exc}"
        except dns.exception.Timeout:
            out["records"][rtype] = []
            out["errors"][rtype] = "timeout"
        except Exception as exc:  # noqa: BLE001 - resolver can raise odd errors
            out["records"][rtype] = []
            out["errors"][rtype] = f"{type(exc).__name__}: {exc}"
    return out


async def resolve_records(
    domain: str,
    record_types: tuple[str, ...] = DEFAULT_TYPES,
    lifetime: float = 4.0,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Resolve records; returns {"records": {...}, "errors": {...}}."""
    settings = get_settings()
    cache_key = f"dns:{domain}:{','.join(record_types)}"

    if use_cache:
        cached = await cache_get(cache_key)
        if cached is not None:
            logger.debug("DNS cache hit for %s", domain)
            return cached

    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(None, _resolve_sync, domain, record_types, lifetime)

    if result["errors"]:
        logger.info("DNS partial failure for %s: %s", domain, result["errors"])

    if use_cache:
        await cache_set(cache_key, result, settings.cache_ttl_dns)
    return result


async def mail_security(domain: str) -> dict[str, Any]:
    """MX + SPF + DMARC — the exact subset email_scanner needs."""
    base = await resolve_records(domain, ("MX", "TXT"))
    dmarc = await resolve_records(f"_dmarc.{domain}", ("TXT",))

    mx = base["records"].get("MX", [])
    spf = next((t for t in base["records"].get("TXT", []) if "v=spf1" in t), None)
    dmarc_record = next((t for t in dmarc["records"].get("TXT", []) if "v=DMARC1" in t), None)

    return {
        "has_mx": bool(mx),
        "mx_records": mx,
        "spf_record": spf,
        "dmarc_record": dmarc_record,
        "errors": {**base["errors"], **{f"_dmarc.{k}": v for k, v in dmarc["errors"].items()}},
    }

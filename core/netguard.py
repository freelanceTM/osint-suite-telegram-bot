"""SSRF protection (audit S3, High).

The old `DomainScanner.clean_domain()` happily accepted `localhost`,
`127.0.0.1` and `169.254.169.254`, then fetched `https://{domain}` with
`ssl=False` + `allow_redirects=True` and returned the status code, `Server`
header and `<title>` of the internal page to the Telegram user — a textbook
SSRF read primitive against cloud metadata.

This module:
  * validates hostname syntax,
  * resolves it and rejects every non-public address family,
  * re-validates on EVERY redirect hop (DNS rebinding / redirect chains).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from core.config import get_settings
from core.logging_conf import get_logger

logger = get_logger(__name__)

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9-_]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-_]{1,63}(?<!-))*\.?$")

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

# Extra ranges that ipaddress does not flag as "private" but must never be reached.
_EXTRA_BLOCKED_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64
    ipaddress.ip_network("100::/64"),  # discard-only
)


class SSRFError(ValueError):
    """Raised when a target resolves to a non-public address."""


@dataclass(frozen=True)
class HostValidation:
    hostname: str
    addresses: tuple[str, ...]


def is_public_ip(ip: str | ipaddress._BaseAddress) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.is_site_local:
            return False
        # IPv4-mapped/compat addresses must be judged on the embedded IPv4.
        mapped = addr.ipv4_mapped or (addr.sixtofour if addr.sixtofour else None)
        if mapped is not None and not is_public_ip(mapped):
            return False

    for net in _EXTRA_BLOCKED_NETS:
        if addr.version == net.version and addr in net:
            return False

    return True


def is_valid_hostname(hostname: str) -> bool:
    hostname = hostname.strip()
    if not hostname or len(hostname) > 253:
        return False
    return bool(_HOSTNAME_RE.match(hostname))


def _resolve(hostname: str) -> list[str]:
    try:
        infos: Iterable[tuple] = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFError(f"Не удалось разрешить имя хоста: {hostname}") from exc
    return sorted({info[4][0] for info in infos})


def validate_public_host(hostname: str, *, allow_private: bool | None = None) -> HostValidation:
    """Resolve `hostname` and ensure every A/AAAA record is publicly routable."""
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.allow_private_targets

    host = hostname.strip().rstrip(".").lower()
    if not host:
        raise SSRFError("Пустое имя хоста")

    if host in BLOCKED_HOSTNAMES:
        raise SSRFError(f"Доступ к внутреннему хосту запрещён: {host}")

    # Literal IP?
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        if not allow_private and not is_public_ip(literal):
            raise SSRFError(f"Адрес {host} принадлежит внутреннему/зарезервированному диапазону")
        return HostValidation(hostname=host, addresses=(str(literal),))

    if not is_valid_hostname(host):
        raise SSRFError(f"Некорректное имя хоста: {host}")

    addresses = _resolve(host)
    if not addresses:
        raise SSRFError(f"Имя {host} не разрешается в IP-адрес")

    if not allow_private:
        for addr in addresses:
            if not is_public_ip(addr):
                raise SSRFError(f"Хост {host} разрешается во внутренний адрес {addr} — запрос заблокирован")

    return HostValidation(hostname=host, addresses=tuple(addresses))


def validate_public_url(url: str, *, allow_private: bool | None = None) -> HostValidation:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise SSRFError(f"Схема {parts.scheme!r} запрещена")
    if not parts.hostname:
        raise SSRFError("URL без хоста")
    return validate_public_host(parts.hostname, allow_private=allow_private)


def is_safe_link(url: str | None) -> bool:
    """Allow only http/https links in rendered output (blocks javascript:/data:/tg:)."""
    if not url:
        return False
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        return False
    return scheme in {"http", "https"}

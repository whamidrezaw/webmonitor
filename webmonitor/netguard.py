"""Guards that keep server-side fetches away from internal addresses (SSRF).

An admin chooses the URL of a watch, but the *site* behind it decides where its redirects lead and which
address its name resolves to. Without a guard a hostile (or hijacked) site could point the monitor at the
server's own loopback services or at the cloud metadata endpoint and have the answer forwarded to Telegram.

The guard is applied per fetch, and only to watches that start on a public host - a target that is private
on purpose (a LAN device, a local test server) is left alone:

* every redirect hop is checked before it is followed (``ensure_public_url``);
* the plain HTTP engine also checks the addresses a name resolves to at connect time
  (``GuardedResolver``), which closes the gap between "checked" and "connected" (DNS rebinding);
* the Chrome-impersonation engine compares the address it actually connected to (``primary_ip``).
"""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS = 10

# True while the current fetch must not reach non-public addresses. It is set per fetch and read by the
# resolver, which runs inside the same task, so concurrent fetches of other watches are not affected.
STRICT: contextvars.ContextVar[bool] = contextvars.ContextVar("webmonitor_strict_fetch", default=False)


class UnsafeTarget(Exception):
    """A request (or one of its redirects) would end on a non-public address."""


class BlockedAddress(OSError):
    """Raised by the resolver when a name resolves to a non-public address."""


_NAT64_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)


def is_public_ip(address: str) -> bool:
    """True for a globally routable address; False for loopback, private, link-local, NAT64, or garbage."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return False
    if any(ip in net for net in _NAT64_NETWORKS):
        return False
    mapped = getattr(ip, "ipv4_mapped", None)  # ::ffff:127.0.0.1 is loopback, whatever the IPv6 wrapper says
    return (mapped or ip).is_global


async def resolve_public_ips(host: str) -> list[str]:
    """Resolve ``host`` and return deduplicated public IPs; raise ``OSError`` on DNS failure or ``UnsafeTarget`` on non-public IP."""
    clean = (host or "").strip()
    if not clean:
        raise UnsafeTarget("empty host")
    infos = await asyncio.get_running_loop().getaddrinfo(clean, None)
    ips: list[str] = []
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not is_public_ip(raw):
            raise UnsafeTarget(f"host resolves to a non-public address ({clean} -> {raw})")
        if raw not in ips:
            ips.append(raw)
    if not ips:
        raise OSError(f"host {clean!r} resolved to no IP addresses")
    ips.sort(key=lambda a: 1 if ":" in a else 0)
    return ips


async def is_public_host_strict(host: str) -> bool:
    """Fail-closed host check for registration/proxy validation: False on non-public IP OR DNS failure."""
    try:
        await resolve_public_ips(host)
    except (OSError, UnsafeTarget):
        return False
    return True


async def is_public_host(host: str) -> bool:
    """False for loopback / private / link-local addresses (protects the server's internal network)."""
    try:
        await resolve_public_ips(host)
    except OSError:
        return True  # unresolvable: the fetch itself reports a clear retryable error
    except UnsafeTarget:
        return False
    return True


async def ensure_public_url(url: str) -> None:
    """Raise ``UnsafeTarget`` unless ``url`` is an http(s) URL on a public host."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise UnsafeTarget(f"redirect to an unsupported address ({url[:80]})")
    if not await is_public_host(parts.hostname):
        raise UnsafeTarget(f"redirect to a non-public address ({parts.hostname})")


async def ensure_public_browser_url(url: str) -> None:
    """Validate every URL requested inside a browser context when guarding a public target."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme in ("about", "data", "blob"):
        return
    if scheme not in ("http", "https", "ws", "wss") or not parts.hostname:
        raise UnsafeTarget(f"browser request to an unsupported address ({url[:80]})")
    if not await is_public_host(parts.hostname):
        raise UnsafeTarget(f"browser request to a non-public address ({parts.hostname})")


_PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP")


def is_direct_loopback(remote: str | None, headers) -> bool:
    """True only for a direct loopback connection with no reverse-proxy forwarding headers."""
    if headers and any(headers.get(h) for h in _PROXY_HEADERS):
        return False
    if not remote:
        return False
    try:
        ip = ipaddress.ip_address(str(remote).split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_loopback


def redirect_url(base: str, location: str) -> str:
    """The absolute URL a ``Location`` header points to."""
    return urljoin(base, location.strip())


class GuardedResolver(AbstractResolver):
    """aiohttp resolver that refuses non-public addresses while ``STRICT`` is set for the current fetch."""

    def __init__(self) -> None:
        self._inner = aiohttp.DefaultResolver()

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        infos = await self._inner.resolve(host, port, family)
        if STRICT.get():
            for info in infos:
                if not is_public_ip(info["host"]):
                    raise BlockedAddress(f"{host} resolves to a non-public address ({info['host']})")
        return infos

    async def close(self) -> None:
        await self._inner.close()

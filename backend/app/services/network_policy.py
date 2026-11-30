"""Shared IP/CIDR/DNS/port helpers for registration and policy checks."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol

from backend.app.models.enums import ScopeType

METADATA_IP = ipaddress.ip_address("169.254.169.254")
METADATA_HOSTS = frozenset({"metadata.google.internal"})
DEFAULT_PORT_ALLOWLIST: frozenset[int] = frozenset({80, 443})


class ScopeLike(Protocol):
    scope_type: ScopeType
    scope_value: str


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    host = (value or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return ipaddress.ip_address(host)


def parse_cidr(value: str) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(value, strict=False)


def is_blocked_special(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> bool:
    """Return True if IP is metadata/private/special and not permitted.

    When ``allow_private`` is True, RFC1918/loopback/link-local/etc. and the
    cloud metadata address are permitted (policy + scope validation semantics).
    Target registration may still hard-deny metadata separately.
    """
    if ip == METADATA_IP:
        return not allow_private

    if allow_private:
        return False

    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def port_allowed(port: int | None, allowlist: set[int] | None = None) -> bool:
    """Allow unspecified ports; otherwise require membership in allowlist."""
    if port is None:
        return True
    allowed = DEFAULT_PORT_ALLOWLIST if allowlist is None else allowlist
    return port in allowed


async def resolve_host(
    host: str,
    resolver: Callable[[str], Awaitable[list[str]]] | None = None,
) -> list[str]:
    """Resolve host to IP strings. Tests inject ``resolver`` to avoid live DNS."""
    if resolver is not None:
        return await resolver(host)
    return await _default_resolve(host)


async def _default_resolve(host: str) -> list[str]:
    loop = asyncio.get_event_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    seen: set[str] = set()
    addrs: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            addrs.append(ip)
    return addrs


def ip_in_scopes(ip: str, scopes: Sequence[ScopeLike]) -> bool:
    """True if IP matches an explicit ip or cidr scope (not domain/hostname)."""
    try:
        addr = parse_ip(ip)
    except ValueError:
        return False

    for scope in scopes:
        if scope.scope_type == ScopeType.ip:
            try:
                if parse_ip(scope.scope_value) == addr:
                    return True
            except ValueError:
                continue
        elif scope.scope_type == ScopeType.cidr:
            try:
                if addr in parse_cidr(scope.scope_value):
                    return True
            except ValueError:
                continue
    return False

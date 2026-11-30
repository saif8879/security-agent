"""Canonicalize and validate TargetScope values by type."""

from __future__ import annotations

import ipaddress
import re

from backend.app.models.enums import ScopeType

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_METADATA_HOSTS = frozenset({"metadata.google.internal"})
_METADATA_IP = ipaddress.ip_address("169.254.169.254")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$")


class ScopeValidationError(ValueError):
    """Raised when a scope_value fails structural or network validation."""


def canonicalize_scope_value(
    scope_type: ScopeType,
    raw: str,
    *,
    allow_private_network: bool,
) -> str:
    """Validate and return the canonical stored scope_value."""
    value = (raw or "").strip()
    if not value:
        raise ScopeValidationError("scope_value is required")

    if scope_type in (ScopeType.domain, ScopeType.hostname):
        return _canonicalize_host(value, allow_private_network=allow_private_network)

    if scope_type == ScopeType.ip:
        return _canonicalize_ip(value, allow_private_network=allow_private_network)

    if scope_type == ScopeType.cidr:
        return _canonicalize_cidr(value, allow_private_network=allow_private_network)

    if scope_type == ScopeType.repository:
        if not _REPO_RE.match(value):
            raise ScopeValidationError("invalid repository scope format")
        return value

    raise ScopeValidationError(f"unsupported scope_type: {scope_type}")


def _canonicalize_host(value: str, *, allow_private_network: bool) -> str:
    host = value.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    if host in _METADATA_HOSTS and not allow_private_network:
        raise ScopeValidationError("cloud metadata host is not allowed")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not _DOMAIN_RE.match(host):
            raise ScopeValidationError("invalid hostname or domain")
        return host

    blocked = _ip_blocked_reason(ip, allow_private_network=allow_private_network)
    if blocked:
        raise ScopeValidationError(blocked)
    return str(ip)


def _canonicalize_ip(value: str, *, allow_private_network: bool) -> str:
    host = value.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ScopeValidationError("invalid IP address") from exc

    blocked = _ip_blocked_reason(ip, allow_private_network=allow_private_network)
    if blocked:
        raise ScopeValidationError(blocked)
    return str(ip)


def _canonicalize_cidr(value: str, *, allow_private_network: bool) -> str:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ScopeValidationError("invalid CIDR") from exc

    if not allow_private_network:
        if _METADATA_IP in network:
            raise ScopeValidationError("cloud metadata address is not allowed")
        if (
            network.is_private
            or network.is_loopback
            or network.is_link_local
            or network.is_reserved
            or network.is_multicast
            or network.is_unspecified
        ):
            raise ScopeValidationError(
                "private/loopback/link-local scopes require allow_private_network"
            )

    return str(network)


def _ip_blocked_reason(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_network: bool,
) -> str | None:
    if ip == _METADATA_IP:
        if allow_private_network:
            return None
        return "cloud metadata address is not allowed"

    if allow_private_network:
        return None

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return "private/loopback/link-local addresses require allow_private_network"
    return None

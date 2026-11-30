"""Unit tests for shared network policy helpers (Task 5)."""

from __future__ import annotations

from types import SimpleNamespace

import ipaddress
import pytest

from backend.app.models.enums import ScopeType
from backend.app.services import network_policy as np


def test_parse_ip_v4_and_v6():
    assert np.parse_ip("8.8.8.8") == ipaddress.IPv4Address("8.8.8.8")
    assert np.parse_ip("2001:db8::1") == ipaddress.IPv6Address("2001:db8::1")
    assert np.parse_ip("[2001:db8::1]") == ipaddress.IPv6Address("2001:db8::1")


def test_parse_ip_invalid():
    with pytest.raises(ValueError):
        np.parse_ip("not-an-ip")


def test_parse_cidr_normalizes():
    net = np.parse_cidr("8.8.8.1/24")
    assert str(net) == "8.8.8.0/24"
    v6 = np.parse_cidr("2001:db8::/32")
    assert isinstance(v6, ipaddress.IPv6Network)


def test_parse_cidr_invalid():
    with pytest.raises(ValueError):
        np.parse_cidr("not-a-cidr")


def test_is_blocked_special_public_ok():
    assert np.is_blocked_special(np.parse_ip("8.8.8.8"), allow_private=False) is False
    assert np.is_blocked_special(np.parse_ip("2606:4700:4700::1111"), allow_private=False) is False


def test_is_blocked_special_private_and_loopback():
    assert np.is_blocked_special(np.parse_ip("10.0.0.1"), allow_private=False) is True
    assert np.is_blocked_special(np.parse_ip("127.0.0.1"), allow_private=False) is True
    assert np.is_blocked_special(np.parse_ip("169.254.1.1"), allow_private=False) is True
    assert np.is_blocked_special(np.parse_ip("::1"), allow_private=False) is True


def test_is_blocked_special_allow_private_bypasses_rfc1918():
    assert np.is_blocked_special(np.parse_ip("10.0.0.1"), allow_private=True) is False
    assert np.is_blocked_special(np.parse_ip("127.0.0.1"), allow_private=True) is False


def test_is_blocked_special_metadata():
    meta = np.parse_ip("169.254.169.254")
    assert np.is_blocked_special(meta, allow_private=False) is True
    assert np.is_blocked_special(meta, allow_private=True) is False


def test_port_allowed_defaults():
    assert np.port_allowed(80) is True
    assert np.port_allowed(443) is True
    assert np.port_allowed(8080) is False
    assert np.port_allowed(None) is True


def test_port_allowed_custom_allowlist():
    assert np.port_allowed(8080, allowlist={8080, 8443}) is True
    assert np.port_allowed(80, allowlist={8080}) is False


@pytest.mark.asyncio
async def test_resolve_host_uses_injected_resolver():
    async def fake_resolver(host: str) -> list[str]:
        assert host == "cdn.example.com"
        return ["1.2.3.4", "2001:db8::9"]

    addrs = await np.resolve_host("cdn.example.com", resolver=fake_resolver)
    assert addrs == ["1.2.3.4", "2001:db8::9"]


def _scope(scope_type: ScopeType, value: str) -> SimpleNamespace:
    return SimpleNamespace(scope_type=scope_type, scope_value=value)


def test_ip_in_scopes_exact_ip_and_cidr():
    scopes = [
        _scope(ScopeType.ip, "8.8.8.8"),
        _scope(ScopeType.cidr, "203.0.113.0/24"),
        _scope(ScopeType.domain, "example.com"),
    ]
    assert np.ip_in_scopes("8.8.8.8", scopes) is True
    assert np.ip_in_scopes("203.0.113.50", scopes) is True
    assert np.ip_in_scopes("1.1.1.1", scopes) is False


def test_ip_in_scopes_domain_alone_does_not_cover_ip():
    scopes = [_scope(ScopeType.domain, "example.com")]
    assert np.ip_in_scopes("93.184.216.34", scopes) is False


def test_ip_in_scopes_ipv6_cidr():
    scopes = [_scope(ScopeType.cidr, "2001:db8::/32")]
    assert np.ip_in_scopes("2001:db8::abcd", scopes) is True
    assert np.ip_in_scopes("2001:db9::1", scopes) is False

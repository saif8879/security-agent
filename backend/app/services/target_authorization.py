"""Target registration authorization policy (non-LLM, audited)."""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass
from urllib.parse import urlparse

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import get_settings
from backend.app.models.audit_log import AuditLog
from backend.app.models.enums import AuditDecision, TargetType
from backend.app.models.security_target import SecurityTarget
from backend.app.services.network_policy import (
    METADATA_HOSTS,
    METADATA_IP,
    is_blocked_special,
    parse_cidr,
    parse_ip,
)

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_CLOUD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$")


@dataclass(frozen=True)
class AuthorizationResult:
    allowed: bool
    reason: str
    decision: str


class IdentifierValidationError(ValueError):
    """Raised when a target identifier fails structural validation."""


def canonicalize_identifier(target_type: TargetType, raw: str) -> str:
    """Validate and return the canonical stored identifier."""
    value = (raw or "").strip()
    if not value:
        raise IdentifierValidationError("identifier is required")

    if target_type in (TargetType.domain, TargetType.api):
        return _canonicalize_web_api(value)

    if target_type == TargetType.server:
        return _canonicalize_host_or_name(value)

    if target_type == TargetType.ip_range:
        return _canonicalize_ip_range(value)

    if target_type == TargetType.repository:
        if not _CLOUD_ID_RE.match(value):
            raise IdentifierValidationError("invalid identifier format")
        return value

    if not _CLOUD_ID_RE.match(value):
        raise IdentifierValidationError("invalid identifier format")
    return value


def _canonicalize_ip_range(value: str) -> str:
    try:
        network = parse_cidr(value)
    except ValueError as exc:
        raise IdentifierValidationError("invalid IP or CIDR") from exc
    return str(network)


def _canonicalize_web_api(value: str) -> str:
    if "://" in value or value.startswith("//"):
        parsed = urlparse(value if "://" in value else f"http:{value}")
        if parsed.scheme not in ("http", "https"):
            raise IdentifierValidationError("only http(s) schemes are allowed")
        if parsed.username is not None or parsed.password is not None:
            raise IdentifierValidationError("credentials are not allowed in identifier")
        host = parsed.hostname
        if not host:
            raise IdentifierValidationError("missing hostname")
        return _normalize_host(host)

    if "@" in value:
        raise IdentifierValidationError("credentials are not allowed in identifier")

    # Strip optional path accidentally included without scheme.
    host = value.split("/", 1)[0]
    if ":" in host and not _looks_like_ipv6(host):
        # host:port — keep host only
        host, _, port = host.rpartition(":")
        if not port.isdigit():
            raise IdentifierValidationError("invalid host:port")
    return _normalize_host(host)


def _canonicalize_host_or_name(value: str) -> str:
    if "://" in value:
        raise IdentifierValidationError("URL schemes are not allowed for this target type")
    if "@" in value:
        raise IdentifierValidationError("credentials are not allowed in identifier")
    return _normalize_host(value) if _looks_like_ip_or_domain(value) else value


def _looks_like_ipv6(value: str) -> bool:
    try:
        ip = parse_ip(value)
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv6Address)


def _looks_like_ip_or_domain(value: str) -> bool:
    try:
        parse_ip(value)
        return True
    except ValueError:
        return bool(_DOMAIN_RE.match(value))


def _normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(parse_ip(host))
    except ValueError:
        pass
    if not _DOMAIN_RE.match(host):
        raise IdentifierValidationError("invalid hostname or domain")
    return host


def network_scope_blocked(identifier: str, allow_private_network: bool) -> str | None:
    """Return a deny reason if the identifier is out of network scope, else None.

    Registration always denies cloud metadata hosts/IPs even when
    ``allow_private_network`` is True (stricter than scope validation).
    """
    host = identifier.strip().lower().rstrip(".")
    if host in METADATA_HOSTS:
        return "cloud metadata host is not allowed"

    try:
        ip = parse_ip(host)
    except ValueError:
        return None

    # Hard-deny metadata at registration regardless of allow_private_network.
    if ip == METADATA_IP:
        return "cloud metadata address is not allowed"

    if is_blocked_special(ip, allow_private=allow_private_network):
        return "private/loopback/link-local addresses require allow_private_network"
    return None


async def _write_audit(
    session: AsyncSession,
    *,
    project_id: uuid.UUID | None,
    actor: str,
    action: str,
    resource_id: str | None,
    decision: AuditDecision,
    details: dict,
) -> None:
    session.add(
        AuditLog(
            project_id=project_id,
            actor=actor,
            action=action,
            resource_type="security_target",
            resource_id=resource_id,
            decision=decision,
            details=details,
        )
    )


async def authorize_target_registration(
    session: AsyncSession,
    redis: Redis,
    *,
    project_id: uuid.UUID,
    target_type: TargetType,
    identifier: str,
    allow_private_network: bool = False,
    actor: str = "api_key",
) -> AuthorizationResult:
    """Validate, rate-limit, and audit a target registration attempt.

    On success, ``reason`` is the canonical identifier to persist.
    """
    settings = get_settings()
    details_base = {
        "target_type": target_type.value,
        "identifier": identifier,
        "allow_private_network": allow_private_network,
    }

    try:
        canonical = canonicalize_identifier(target_type, identifier)
    except IdentifierValidationError as exc:
        result = AuthorizationResult(
            allowed=False, reason=str(exc), decision=AuditDecision.deny.value
        )
        await _write_audit(
            session,
            project_id=project_id,
            actor=actor,
            action="target_register",
            resource_id=None,
            decision=AuditDecision.deny,
            details={**details_base, "reason": result.reason},
        )
        await session.flush()
        return result

    blocked = network_scope_blocked(canonical, allow_private_network)
    if blocked:
        result = AuthorizationResult(
            allowed=False, reason=blocked, decision=AuditDecision.deny.value
        )
        await _write_audit(
            session,
            project_id=project_id,
            actor=actor,
            action="target_register",
            resource_id=canonical,
            decision=AuditDecision.deny,
            details={**details_base, "canonical": canonical, "reason": result.reason},
        )
        await session.flush()
        return result

    rl_key = f"hermes:rl:target_register:{project_id}"
    count = await redis.incr(rl_key)
    if count == 1:
        await redis.expire(rl_key, 60)
    if count > settings.target_register_rate_limit_per_minute:
        result = AuthorizationResult(
            allowed=False,
            reason="target registration rate limit exceeded",
            decision=AuditDecision.deny.value,
        )
        await _write_audit(
            session,
            project_id=project_id,
            actor=actor,
            action="target_register",
            resource_id=canonical,
            decision=AuditDecision.deny,
            details={
                **details_base,
                "canonical": canonical,
                "reason": result.reason,
                "count": count,
            },
        )
        await session.flush()
        return result

    result = AuthorizationResult(
        allowed=True, reason=canonical, decision=AuditDecision.allow.value
    )
    await _write_audit(
        session,
        project_id=project_id,
        actor=actor,
        action="target_register",
        resource_id=canonical,
        decision=AuditDecision.allow,
        details={**details_base, "canonical": canonical},
    )
    await session.flush()
    return result


async def revalidate_target_for_scan(
    session: AsyncSession,
    target_id: uuid.UUID,
) -> AuthorizationResult:
    """Reload a stored target and re-run network/scope checks before scan enqueue."""
    target = await session.get(SecurityTarget, target_id)
    if target is None:
        return AuthorizationResult(
            allowed=False,
            reason="target not found",
            decision=AuditDecision.deny.value,
        )
    if not target.is_active:
        result = AuthorizationResult(
            allowed=False,
            reason="target is inactive",
            decision=AuditDecision.deny.value,
        )
        await _write_audit(
            session,
            project_id=target.project_id,
            actor="system",
            action="target_revalidate",
            resource_id=str(target.id),
            decision=AuditDecision.deny,
            details={"reason": result.reason},
        )
        await session.flush()
        return result

    try:
        canonical = canonicalize_identifier(target.target_type, target.identifier)
    except IdentifierValidationError as exc:
        result = AuthorizationResult(
            allowed=False, reason=str(exc), decision=AuditDecision.deny.value
        )
        await _write_audit(
            session,
            project_id=target.project_id,
            actor="system",
            action="target_revalidate",
            resource_id=str(target.id),
            decision=AuditDecision.deny,
            details={"reason": result.reason},
        )
        await session.flush()
        return result

    blocked = network_scope_blocked(canonical, target.allow_private_network)
    if blocked:
        result = AuthorizationResult(
            allowed=False, reason=blocked, decision=AuditDecision.deny.value
        )
        await _write_audit(
            session,
            project_id=target.project_id,
            actor="system",
            action="target_revalidate",
            resource_id=str(target.id),
            decision=AuditDecision.deny,
            details={"reason": result.reason, "canonical": canonical},
        )
        await session.flush()
        return result

    result = AuthorizationResult(
        allowed=True, reason=canonical, decision=AuditDecision.allow.value
    )
    await _write_audit(
        session,
        project_id=target.project_id,
        actor="system",
        action="target_revalidate",
        resource_id=str(target.id),
        decision=AuditDecision.allow,
        details={"canonical": canonical},
    )
    await session.flush()
    return result

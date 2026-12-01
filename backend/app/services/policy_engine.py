"""Centralized default-deny authorization policy engine."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.security import Actor
from backend.app.models.authorization_decision import AuthorizationDecision
from backend.app.models.enums import (
    DecisionVerdict,
    Environment,
    ScanMode,
    ScopePermission,
    ScopeType,
)
from backend.app.models.scan_profile import ScanProfile
from backend.app.models.security_target import SecurityTarget
from backend.app.models.target_scope import TargetScope
from backend.app.services.network_policy import (
    DEFAULT_PORT_ALLOWLIST,
    ip_in_scopes,
    is_blocked_special,
    parse_cidr,
    parse_ip,
    port_allowed,
    resolve_host,
)
from backend.app.services.scope_validation import (
    ScopeValidationError,
    canonicalize_scope_value,
)

# Actions the policy engine understands. Unknown → default deny.
_KNOWN_ACTIONS = frozenset({"scan.passive", "scan.active", "enumerate"})
_ACTION_ROLES: dict[str, frozenset[str]] = {
    "scan.passive": frozenset({"admin", "operator"}),
    "scan.active": frozenset({"admin", "operator"}),
    "enumerate": frozenset({"admin", "operator"}),
}
_ACTIVE_ACTIONS = frozenset({"scan.active"})


@dataclass(frozen=True, slots=True)
class PolicyResult:
    allowed: bool
    reason: str
    decision_id: uuid.UUID | None


def actor_fingerprint(actor: Actor) -> str:
    """Persistable actor label: role + first-8 of key fingerprint (never raw key)."""
    return f"{actor.role}:{actor.key_id[:8]}"


def _is_active_action(action: str) -> bool:
    return action in _ACTIVE_ACTIONS


async def check_authorization(
    session: AsyncSession,
    redis: Redis,
    *,
    actor: Actor,
    target_id: uuid.UUID,
    action: str,
    requested_scope: dict,
    scan_profile_id: uuid.UUID,
    resolver: Callable[[str], Awaitable[list[str]]] | None = None,
) -> PolicyResult:
    """Run ordered policy checks (design §7). Always persists AuthorizationDecision."""
    scope_payload: dict[str, Any] = dict(requested_scope or {})

    target = await session.get(SecurityTarget, target_id)
    persist_target_id: uuid.UUID | None = target.id if target is not None else None

    async def _deny(reason: str) -> PolicyResult:
        return await _persist_decision(
            session,
            target_id=persist_target_id,
            action=action,
            requested_scope=scope_payload,
            allowed=False,
            reason=reason,
            actor=actor,
        )

    async def _allow(reason: str) -> PolicyResult:
        return await _persist_decision(
            session,
            target_id=persist_target_id,
            action=action,
            requested_scope=scope_payload,
            allowed=True,
            reason=reason,
            actor=actor,
        )

    # 1. Target exists
    if target is None:
        return await _deny("target not found")

    # 2. Target is active
    if not target.is_active:
        return await _deny("target is inactive")

    # 3. Actor role permits action
    if action not in _KNOWN_ACTIONS:
        return await _deny("action not permitted")
    if actor.role not in _ACTION_ROLES.get(action, frozenset()):
        return await _deny("actor role does not permit action")

    # Redirects / discovered assets never expand scope (step 10)
    if scope_payload.get("redirect") or scope_payload.get("discovered_assets"):
        return await _deny("redirects and discovered assets never expand scope")

    scopes_result = await session.execute(
        select(TargetScope).where(TargetScope.target_id == target.id)
    )
    scopes = list(scopes_result.scalars().all())

    # 4–5. Requested scope matches + permission covers action
    matched, match_reason = _match_requested_scope(
        scopes,
        scope_payload,
        allow_private_network=target.allow_private_network,
        require_active=_is_active_action(action),
    )
    if matched is None:
        return await _deny(match_reason)

    # 6. Scan profile exists, enabled; active mode needs active path
    profile = await session.get(ScanProfile, scan_profile_id)
    if profile is None:
        return await _deny("scan profile not found")
    if not profile.enabled:
        return await _deny("scan profile is disabled")
    if profile.scan_mode == ScanMode.active:
        if matched.permission != ScopePermission.active:
            return await _deny("active scan profile requires active scope permission")
        if not _is_active_action(action):
            return await _deny("active scan profile requires active action")

    # 7. Production restrictions for active
    if target.environment == Environment.production and _is_active_action(action):
        if actor.role != "admin":
            return await _deny("production active scans require admin actor")
        if matched.permission != ScopePermission.active:
            return await _deny("production active scans require active scope")
        if profile.scan_mode != ScanMode.active or not profile.enabled:
            return await _deny(
                "production active scans require an enabled active scan profile"
            )

    # 8. Rate limits via Redis
    rl_key = f"hermes:rl:policy:{target.id}:{profile.id}"
    count = await redis.incr(rl_key)
    if count == 1:
        await redis.expire(rl_key, 60)
    if count > profile.rate_limit:
        return await _deny("policy rate limit exceeded")

    # 11 (partial) + 9. Network / DNS checks for IP and domain/hostname requests
    scope_type_raw = str(scope_payload.get("type") or "").strip().lower()
    scope_value_raw = str(scope_payload.get("value") or "").strip()

    try:
        req_type = ScopeType(scope_type_raw)
    except ValueError:
        return await _deny("unsupported requested scope type")

    # 12. Ports
    port = _extract_port(scope_payload)
    allowlist = _port_allowlist(target.scope_metadata)
    if not port_allowed(port, allowlist=allowlist):
        return await _deny("port is not in the allowed port list")

    if req_type in (ScopeType.ip, ScopeType.cidr):
        blocked = _network_block_reason(
            scope_value_raw if req_type == ScopeType.ip else None,
            scopes=scopes,
            allow_private=target.allow_private_network,
            cidr_value=scope_value_raw if req_type == ScopeType.cidr else None,
        )
        if blocked:
            return await _deny(blocked)

    if req_type in (ScopeType.domain, ScopeType.hostname):
        try:
            host = canonicalize_scope_value(
                req_type,
                scope_value_raw,
                allow_private_network=target.allow_private_network,
            )
        except ScopeValidationError as exc:
            return await _deny(str(exc))

        try:
            resolved = await resolve_host(host, resolver=resolver)
        except OSError:
            return await _deny("dns resolution failed")

        if not resolved:
            return await _deny("dns resolution returned no addresses")

        for ip_str in resolved:
            if not ip_in_scopes(ip_str, scopes):
                return await _deny(
                    "dns resolved IP is not covered by registered ip/cidr scopes"
                )
            try:
                addr = parse_ip(ip_str)
            except ValueError:
                return await _deny("dns resolved an invalid IP address")
            if is_blocked_special(addr, allow_private=target.allow_private_network):
                if not (
                    target.allow_private_network and ip_in_scopes(ip_str, scopes)
                ):
                    return await _deny(
                        "private/metadata addresses require allow_private_network "
                        "and explicit internal scope"
                    )

    return await _allow("authorized")


async def _persist_decision(
    session: AsyncSession,
    *,
    target_id: uuid.UUID | None,
    action: str,
    requested_scope: dict[str, Any],
    allowed: bool,
    reason: str,
    actor: Actor,
) -> PolicyResult:
    row = AuthorizationDecision(
        target_id=target_id,
        requested_action=action,
        requested_scope=requested_scope,
        decision=DecisionVerdict.allowed if allowed else DecisionVerdict.denied,
        reason=reason,
        actor=actor_fingerprint(actor),
    )
    session.add(row)
    await session.flush()
    return PolicyResult(allowed=allowed, reason=reason, decision_id=row.id)


def _permission_restrictiveness(permission: ScopePermission) -> int:
    """Lower rank = more restrictive (passive < active for allowing active actions)."""
    if permission == ScopePermission.passive:
        return 0
    if permission == ScopePermission.active:
        return 1
    return 0


def _most_restrictive_scope(candidates: list[TargetScope]) -> TargetScope:
    return min(candidates, key=lambda s: _permission_restrictiveness(s.permission))


def _match_requested_scope(
    scopes: list[TargetScope],
    requested_scope: dict[str, Any],
    *,
    allow_private_network: bool,
    require_active: bool,
) -> tuple[TargetScope | None, str]:
    scope_type_raw = str(requested_scope.get("type") or "").strip().lower()
    scope_value_raw = str(requested_scope.get("value") or "").strip()
    if not scope_type_raw or not scope_value_raw:
        return None, "requested scope type and value are required"

    try:
        req_type = ScopeType(scope_type_raw)
    except ValueError:
        return None, "unsupported requested scope type"

    try:
        canonical = canonicalize_scope_value(
            req_type,
            scope_value_raw,
            allow_private_network=allow_private_network,
        )
    except ScopeValidationError as exc:
        return None, str(exc)

    matched: TargetScope | None = None

    if req_type == ScopeType.ip:
        # Deterministic: exact IP always beats covering CIDR; overlapping CIDRs
        # take the most restrictive permission (passive wins over active).
        exact_matches: list[TargetScope] = []
        cidr_matches: list[TargetScope] = []
        try:
            addr = parse_ip(canonical)
        except ValueError:
            return None, "invalid IP address"

        for scope in scopes:
            if scope.scope_type == ScopeType.ip and scope.scope_value == canonical:
                exact_matches.append(scope)
            elif scope.scope_type == ScopeType.cidr:
                try:
                    if addr in parse_cidr(scope.scope_value):
                        cidr_matches.append(scope)
                except ValueError:
                    continue

        if exact_matches:
            matched = _most_restrictive_scope(exact_matches)
        elif cidr_matches:
            matched = _most_restrictive_scope(cidr_matches)
        else:
            return None, "requested IP is not in registered scopes"
    else:
        for scope in scopes:
            if scope.scope_type == req_type and scope.scope_value == canonical:
                matched = scope
                break
        if matched is None:
            return None, "requested scope is not registered for this target"

    if require_active and matched.permission != ScopePermission.active:
        return None, "active action requires active scope permission"

    return matched, "ok"


def _extract_port(requested_scope: dict[str, Any]) -> int | None:
    raw = requested_scope.get("port")
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1  # force deny via port_allowed


def _port_allowlist(scope_metadata: dict[str, Any] | None) -> set[int]:
    meta = scope_metadata or {}
    ports = meta.get("ports") or meta.get("port_allowlist")
    if not ports:
        return set(DEFAULT_PORT_ALLOWLIST)
    try:
        return {int(p) for p in ports}
    except (TypeError, ValueError):
        return set(DEFAULT_PORT_ALLOWLIST)


def _network_block_reason(
    ip_value: str | None,
    *,
    scopes: list[TargetScope],
    allow_private: bool,
    cidr_value: str | None = None,
) -> str | None:
    if ip_value is not None:
        try:
            addr = parse_ip(ip_value)
        except ValueError:
            return "invalid IP address"
        if is_blocked_special(addr, allow_private=allow_private):
            if not (allow_private and ip_in_scopes(str(addr), scopes)):
                return (
                    "private/metadata addresses require allow_private_network "
                    "and explicit internal scope"
                )
    if cidr_value is not None and not allow_private:
        try:
            network = parse_cidr(cidr_value)
        except ValueError:
            return "invalid CIDR"
        if (
            network.is_private
            or network.is_loopback
            or network.is_link_local
            or network.is_reserved
            or network.is_multicast
        ):
            return (
                "private/metadata addresses require allow_private_network "
                "and explicit internal scope"
            )
    return None

"""Policy engine authorization checks (Task 6 / v0.2.0)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from backend.app.core.redis import get_redis
from backend.app.core.security import Actor
from backend.app.models.authorization_decision import AuthorizationDecision
from backend.app.models.enums import (
    DecisionVerdict,
    Environment,
    ScanMode,
    ScopePermission,
    ScopeType,
    TargetType,
)
from backend.app.models.project import Project
from backend.app.models.scan_profile import ScanProfile
from backend.app.models.security_target import SecurityTarget
from backend.app.models.target_scope import TargetScope
from backend.app.core.db import async_session_maker
from backend.app.services.policy_engine import check_authorization


def _operator() -> Actor:
    return Actor(key_id="abcdef0123456789", role="operator")


def _admin() -> Actor:
    return Actor(key_id="fedcba9876543210", role="admin")


def _viewer() -> Actor:
    return Actor(key_id="1111222233334444", role="viewer")


async def _default_project(session) -> Project:
    result = await session.execute(select(Project).where(Project.slug == "default"))
    return result.scalar_one()


async def _make_profile(
    session,
    *,
    name: str | None = None,
    scan_mode: ScanMode = ScanMode.passive,
    enabled: bool = True,
    rate_limit: int = 60,
) -> ScanProfile:
    profile = ScanProfile(
        name=name or f"profile-{uuid.uuid4().hex[:8]}",
        description="test profile",
        scan_mode=scan_mode,
        rate_limit=rate_limit,
        timeout_seconds=60,
        enabled=enabled,
    )
    session.add(profile)
    await session.flush()
    return profile


async def _make_target(
    session,
    *,
    identifier: str = "example.com",
    environment: Environment = Environment.development,
    is_active: bool = True,
    allow_private_network: bool = False,
    scope_metadata: dict | None = None,
) -> SecurityTarget:
    project = await _default_project(session)
    target = SecurityTarget(
        project_id=project.id,
        target_type=TargetType.domain,
        identifier=identifier,
        name=identifier,
        display_name=identifier,
        environment=environment,
        scope_metadata=scope_metadata or {},
        allow_private_network=allow_private_network,
        is_active=is_active,
    )
    session.add(target)
    await session.flush()
    return target


async def _add_scope(
    session,
    target: SecurityTarget,
    *,
    scope_type: ScopeType,
    scope_value: str,
    permission: ScopePermission = ScopePermission.passive,
) -> TargetScope:
    scope = TargetScope(
        target_id=target.id,
        scope_type=scope_type,
        scope_value=scope_value,
        permission=permission,
    )
    session.add(scope)
    await session.flush()
    return scope


async def _resolve_only(ips: list[str]):
    async def _resolver(_host: str) -> list[str]:
        return list(ips)

    return _resolver


@pytest.mark.asyncio
async def test_inactive_target_denied():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="inactive.example.com", is_active=False)
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="inactive.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="8.8.8.8"
        )
        profile = await _make_profile(session)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "inactive.example.com"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["8.8.8.8"]),
        )

        assert result.allowed is False
        assert "inactive" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_unregistered_domain_denied():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="known.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="known.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="1.1.1.1"
        )
        profile = await _make_profile(session)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "evil.example.net"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["1.1.1.1"]),
        )

        assert result.allowed is False
        assert "scope" in result.reason.lower() or "unregistered" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_unauthorized_ip_denied():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="ip-target.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="ip-target.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="8.8.4.4"
        )
        profile = await _make_profile(session)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "ip", "value": "9.9.9.9"},
            scan_profile_id=profile.id,
        )

        assert result.allowed is False
        assert "ip" in result.reason.lower() or "scope" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_disabled_profile_denied():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="profile.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="profile.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="4.2.2.1"
        )
        profile = await _make_profile(session, enabled=False)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "profile.example.com"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["4.2.2.1"]),
        )

        assert result.allowed is False
        assert "profile" in result.reason.lower() or "disabled" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_production_active_requires_admin_active_scope_and_profile():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(
            session,
            identifier="prod.example.com",
            environment=Environment.production,
        )
        await _add_scope(
            session,
            target,
            scope_type=ScopeType.domain,
            scope_value="prod.example.com",
            permission=ScopePermission.active,
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="1.0.0.1"
        )
        active_profile = await _make_profile(session, scan_mode=ScanMode.active)
        await session.commit()

        operator_denied = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.active",
            requested_scope={"type": "domain", "value": "prod.example.com"},
            scan_profile_id=active_profile.id,
            resolver=await _resolve_only(["1.0.0.1"]),
        )
        assert operator_denied.allowed is False
        assert "production" in operator_denied.reason.lower()

        admin_allowed = await check_authorization(
            session,
            redis,
            actor=_admin(),
            target_id=target.id,
            action="scan.active",
            requested_scope={"type": "domain", "value": "prod.example.com"},
            scan_profile_id=active_profile.id,
            resolver=await _resolve_only(["1.0.0.1"]),
        )
        assert admin_allowed.allowed is True


@pytest.mark.asyncio
async def test_dns_extra_ip_denied():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="cdn.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="cdn.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="104.16.0.1"
        )
        profile = await _make_profile(session)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "cdn.example.com"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["104.16.0.1", "151.101.1.1"]),
        )

        assert result.allowed is False
        assert "dns" in result.reason.lower() or "ip" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_default_deny_unknown_action_and_missing_target():
    redis = get_redis()
    async with async_session_maker() as session:
        profile = await _make_profile(session)
        await session.commit()
        missing_id = uuid.uuid4()

        missing = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=missing_id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "nowhere.example"},
            scan_profile_id=profile.id,
        )
        assert missing.allowed is False
        assert missing.decision_id is not None

        target = await _make_target(session, identifier="deny.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="deny.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="8.8.8.8"
        )
        await session.commit()

        unknown_action = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.exploit",
            requested_scope={"type": "domain", "value": "deny.example.com"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["8.8.8.8"]),
        )
        assert unknown_action.allowed is False

        viewer_denied = await check_authorization(
            session,
            redis,
            actor=_viewer(),
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "deny.example.com"},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["8.8.8.8"]),
        )
        assert viewer_denied.allowed is False


@pytest.mark.asyncio
async def test_exact_ip_passive_beats_covering_cidr_active_for_active_action():
    """Exact IP scope wins over covering CIDR; passive IP must not elevate via active CIDR."""
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="overlap.example.com")
        # Insert CIDR (active) first so DB order would privilege it under first-hit matching.
        await _add_scope(
            session,
            target,
            scope_type=ScopeType.cidr,
            scope_value="8.8.8.0/24",
            permission=ScopePermission.active,
        )
        await _add_scope(
            session,
            target,
            scope_type=ScopeType.ip,
            scope_value="8.8.8.8",
            permission=ScopePermission.passive,
        )
        active_profile = await _make_profile(session, scan_mode=ScanMode.active)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.active",
            requested_scope={"type": "ip", "value": "8.8.8.8"},
            scan_profile_id=active_profile.id,
        )

        assert result.allowed is False
        assert "active" in result.reason.lower() and "permission" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_overlapping_cidrs_use_most_restrictive_permission():
    """With no exact IP, overlapping CIDRs take the most restrictive permission."""
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="cidr-overlap.example.com")
        await _add_scope(
            session,
            target,
            scope_type=ScopeType.cidr,
            scope_value="1.1.1.0/24",
            permission=ScopePermission.active,
        )
        await _add_scope(
            session,
            target,
            scope_type=ScopeType.cidr,
            scope_value="1.1.1.0/28",
            permission=ScopePermission.passive,
        )
        active_profile = await _make_profile(session, scan_mode=ScanMode.active)
        await session.commit()

        result = await check_authorization(
            session,
            redis,
            actor=_operator(),
            target_id=target.id,
            action="scan.active",
            requested_scope={"type": "ip", "value": "1.1.1.1"},
            scan_profile_id=active_profile.id,
        )

        assert result.allowed is False
        assert "active" in result.reason.lower() and "permission" in result.reason.lower()
        assert result.decision_id is not None


@pytest.mark.asyncio
async def test_authorization_decision_row_written_with_actor_fingerprint():
    redis = get_redis()
    async with async_session_maker() as session:
        target = await _make_target(session, identifier="audit.example.com")
        await _add_scope(
            session, target, scope_type=ScopeType.domain, scope_value="audit.example.com"
        )
        await _add_scope(
            session, target, scope_type=ScopeType.ip, scope_value="8.8.8.8"
        )
        profile = await _make_profile(session)
        await session.commit()

        actor = _operator()
        result = await check_authorization(
            session,
            redis,
            actor=actor,
            target_id=target.id,
            action="scan.passive",
            requested_scope={"type": "domain", "value": "audit.example.com", "port": 443},
            scan_profile_id=profile.id,
            resolver=await _resolve_only(["8.8.8.8"]),
        )
        assert result.allowed is True
        assert result.decision_id is not None

        row = await session.get(AuthorizationDecision, result.decision_id)
        assert row is not None
        assert row.decision == DecisionVerdict.allowed
        assert row.requested_action == "scan.passive"
        assert row.target_id == target.id
        # role + first-8 of sha256 fingerprint (Actor.key_id), never raw key
        assert row.actor == f"operator:{actor.key_id[:8]}"
        assert "operator-key" not in row.actor
        assert len(row.actor.split(":", 1)[1]) == 8

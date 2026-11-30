"""Pytest fixtures: ASGI client, API key headers, hermes_test DB cleanup."""

from __future__ import annotations

import os

# Ensure role map for RBAC tests before Settings / app import (cache-safe).
os.environ.setdefault(
    "HERMES_API_KEYS_JSON",
    '{"admin-key":"admin","operator-key":"operator","viewer-key":"viewer"}',
)

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from backend.app.core.config import get_settings
from backend.app.core.db import async_session_maker, engine
from backend.app.core.redis import close_redis, get_redis
from backend.app.main import app
from backend.app.services.bootstrap import ensure_default_project

pytest_plugins: list[str] = []

# Clear cached settings in case another import warmed an empty cache.
get_settings.cache_clear()


@pytest.fixture(scope="session")
def settings():
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture(scope="session", autouse=True)
def _require_hermes_test_database(settings):
    assert "hermes_test" in settings.database_url, (
        "Tests must use hermes_test DB; "
        f"got DATABASE_URL={settings.database_url!r}"
    )
    assert "hermes_test" in settings.database_url_sync, (
        "Tests must use hermes_test DB; "
        f"got DATABASE_URL_SYNC={settings.database_url_sync!r}"
    )


@pytest.fixture
def api_headers(settings) -> dict[str, str]:
    """Lone HERMES_API_KEY → admin (backward-compatible existing suites)."""
    return {"X-API-Key": settings.hermes_api_key}


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"X-API-Key": "admin-key"}


@pytest.fixture
def operator_headers() -> dict[str, str]:
    return {"X-API-Key": "operator-key"}


@pytest.fixture
def viewer_headers() -> dict[str, str]:
    return {"X-API-Key": "viewer-key"}


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture(autouse=True)
async def _reset_state():
    """Truncate mutable tables and clear rate-limit keys between tests."""
    # Drop clients/pools bound to a previous event loop (function-scoped loops).
    await engine.dispose()
    await close_redis()

    async with engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE "
                "audit_logs, remediation_approvals, security_findings, "
                "scan_jobs, security_agents, authorization_decisions, "
                "target_scopes, security_targets, users, projects "
                "RESTART IDENTITY CASCADE"
            )
        )
    async with async_session_maker() as session:
        await ensure_default_project(session)

    redis = get_redis()
    keys = await redis.keys("hermes:rl:target_register:*")
    if keys:
        await redis.delete(*keys)
    policy_keys = await redis.keys("hermes:rl:policy:*")
    if policy_keys:
        await redis.delete(*policy_keys)

    yield

    await engine.dispose()
    await close_redis()

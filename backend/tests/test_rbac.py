"""RBAC API key role map tests (Task 1 / v0.2.0)."""

from __future__ import annotations

import pytest


def _payload(**overrides):
    base = {
        "target_type": "domain",
        "identifier": "rbac.example.com",
        "display_name": "RBAC Example",
        "scope_metadata": {},
        "allow_private_network": False,
    }
    base.update(overrides)
    return base


@pytest.mark.asyncio
async def test_missing_key_401(client):
    r = await client.get("/api/v1/targets")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_bad_key_401(client):
    r = await client.get(
        "/api/v1/targets",
        headers={"X-API-Key": "not-a-configured-key"},
    )
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_viewer_cannot_create_target(client, viewer_headers):
    r = await client.post(
        "/api/v1/targets",
        headers=viewer_headers,
        json=_payload(),
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_viewer_can_list_targets(client, viewer_headers):
    r = await client.get("/api/v1/targets", headers=viewer_headers)
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_operator_can_create_target(client, operator_headers):
    r = await client.post(
        "/api/v1/targets",
        headers=operator_headers,
        json=_payload(identifier="operator.example.com"),
    )
    assert r.status_code == 201


@pytest.mark.asyncio
async def test_admin_can_create_target(client, admin_headers):
    r = await client.post(
        "/api/v1/targets",
        headers=admin_headers,
        json=_payload(identifier="admin.example.com"),
    )
    assert r.status_code == 201


@pytest.mark.asyncio
async def test_lone_hermes_api_key_acts_as_admin(client, api_headers):
    r = await client.post(
        "/api/v1/targets",
        headers=api_headers,
        json=_payload(identifier="fallback.example.com"),
    )
    assert r.status_code == 201

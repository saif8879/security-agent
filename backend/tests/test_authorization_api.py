"""Authorization check and decisions HTTP APIs (Task 7 / v0.2.0)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from backend.app.core.db import async_session_maker
from backend.app.models.scan_profile import ScanProfile
from backend.app.services.scan_profile_bootstrap import DEFAULT_PASSIVE_NAME


def _target_payload(**overrides):
    base = {
        "target_type": "domain",
        "identifier": "authz.example.com",
        "display_name": "Authz Example",
        "scope_metadata": {},
        "allow_private_network": False,
    }
    base.update(overrides)
    return base


async def _create_target(client, headers, **overrides) -> dict:
    r = await client.post(
        "/api/v1/targets",
        json=_target_payload(**overrides),
        headers=headers,
    )
    assert r.status_code == 201, r.text
    return r.json()


async def _add_ip_scope(client, headers, target_id: str, ip: str = "8.8.8.8") -> dict:
    r = await client.post(
        f"/api/v1/targets/{target_id}/scopes",
        json={
            "scope_type": "ip",
            "scope_value": ip,
            "permission": "passive",
        },
        headers=headers,
    )
    assert r.status_code == 201, r.text
    return r.json()


async def _default_passive_profile_id() -> uuid.UUID:
    async with async_session_maker() as session:
        result = await session.execute(
            select(ScanProfile).where(ScanProfile.name == DEFAULT_PASSIVE_NAME)
        )
        profile = result.scalar_one_or_none()
        assert profile is not None, "default-passive scan profile must exist"
        return profile.id


async def _check_payload(target_id: str, profile_id: uuid.UUID, **overrides) -> dict:
    base = {
        "target_id": target_id,
        "action": "scan.passive",
        "requested_scope": {"type": "ip", "value": "8.8.8.8"},
        "scan_profile_id": str(profile_id),
    }
    base.update(overrides)
    return base


@pytest.mark.asyncio
async def test_post_check_allowed_and_persists(client, operator_headers, viewer_headers):
    target = await _create_target(
        client, operator_headers, identifier="check-ok.example.com"
    )
    await _add_ip_scope(client, operator_headers, target["id"])
    profile_id = await _default_passive_profile_id()

    r = await client.post(
        "/api/v1/authorization/check",
        json=await _check_payload(target["id"], profile_id),
        headers=operator_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "allowed"
    assert body["reason"]
    assert body["decision_id"]

    listed = await client.get(
        "/api/v1/authorization/decisions",
        params={"target_id": target["id"]},
        headers=viewer_headers,
    )
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert any(item["id"] == body["decision_id"] for item in items)
    match = next(item for item in items if item["id"] == body["decision_id"])
    assert match["decision"] == "allowed"
    assert match["target_id"] == target["id"]
    assert match["requested_action"] == "scan.passive"
    assert match["actor"].startswith("operator:")


@pytest.mark.asyncio
async def test_post_check_denied_persists_decision(client, operator_headers, viewer_headers):
    target = await _create_target(
        client, operator_headers, identifier="check-deny.example.com"
    )
    # No scopes registered → deny, but decision must still persist after commit.
    profile_id = await _default_passive_profile_id()

    r = await client.post(
        "/api/v1/authorization/check",
        json=await _check_payload(target["id"], profile_id),
        headers=operator_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "denied"
    assert body["decision_id"]

    listed = await client.get(
        "/api/v1/authorization/decisions",
        headers=viewer_headers,
    )
    assert listed.status_code == 200
    ids = {item["id"] for item in listed.json()["items"]}
    assert body["decision_id"] in ids


@pytest.mark.asyncio
async def test_post_check_viewer_forbidden(client, operator_headers, viewer_headers):
    target = await _create_target(
        client, operator_headers, identifier="check-rbac.example.com"
    )
    await _add_ip_scope(client, operator_headers, target["id"])
    profile_id = await _default_passive_profile_id()

    r = await client.post(
        "/api/v1/authorization/check",
        json=await _check_payload(target["id"], profile_id),
        headers=viewer_headers,
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_post_check_unauthenticated_401(client, operator_headers):
    target = await _create_target(
        client, operator_headers, identifier="check-unauth.example.com"
    )
    profile_id = await _default_passive_profile_id()

    r = await client.post(
        "/api/v1/authorization/check",
        json=await _check_payload(target["id"], profile_id),
    )
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_get_decisions_viewer_ok_and_filter(
    client, operator_headers, viewer_headers
):
    t1 = await _create_target(client, operator_headers, identifier="dec-a.example.com")
    t2 = await _create_target(client, operator_headers, identifier="dec-b.example.com")
    profile_id = await _default_passive_profile_id()

    for target in (t1, t2):
        r = await client.post(
            "/api/v1/authorization/check",
            json=await _check_payload(target["id"], profile_id),
            headers=operator_headers,
        )
        assert r.status_code == 200

    all_dec = await client.get(
        "/api/v1/authorization/decisions",
        headers=viewer_headers,
    )
    assert all_dec.status_code == 200
    assert all_dec.json()["total"] >= 2

    filtered = await client.get(
        "/api/v1/authorization/decisions",
        params={"target_id": t1["id"]},
        headers=viewer_headers,
    )
    assert filtered.status_code == 200
    body = filtered.json()
    assert body["total"] >= 1
    assert all(item["target_id"] == t1["id"] for item in body["items"])


@pytest.mark.asyncio
async def test_get_decisions_paginated(client, operator_headers, viewer_headers):
    target = await _create_target(
        client, operator_headers, identifier="dec-page.example.com"
    )
    profile_id = await _default_passive_profile_id()

    for _ in range(3):
        r = await client.post(
            "/api/v1/authorization/check",
            json=await _check_payload(target["id"], profile_id),
            headers=operator_headers,
        )
        assert r.status_code == 200

    page = await client.get(
        "/api/v1/authorization/decisions",
        params={"target_id": target["id"], "limit": 2, "offset": 0},
        headers=viewer_headers,
    )
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 3
    assert body["limit"] == 2
    assert body["offset"] == 0
    assert len(body["items"]) == 2

    page2 = await client.get(
        "/api/v1/authorization/decisions",
        params={"target_id": target["id"], "limit": 2, "offset": 2},
        headers=viewer_headers,
    )
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1


@pytest.mark.asyncio
async def test_get_decisions_unauthenticated_401(client):
    r = await client.get("/api/v1/authorization/decisions")
    assert r.status_code == 401

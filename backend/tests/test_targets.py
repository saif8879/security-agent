"""Target registration API tests (Task 8)."""

from __future__ import annotations

import uuid

import pytest

from backend.app.core.db import async_session_maker
from backend.app.services.bootstrap import ensure_default_project


def _payload(**overrides):
    base = {
        "target_type": "domain",
        "identifier": "example.com",
        "display_name": "Example",
        "scope_metadata": {},
        "allow_private_network": False,
    }
    base.update(overrides)
    return base


@pytest.mark.asyncio
async def test_register_target_success(client, api_headers):
    r = await client.post("/api/v1/targets", json=_payload(), headers=api_headers)
    assert r.status_code == 201
    body = r.json()
    assert body["identifier"] == "example.com"
    assert body["target_type"] == "domain"
    assert body["display_name"] == "Example"
    assert body["allow_private_network"] is False
    assert body["is_active"] is True
    assert "id" in body
    assert "project_id" in body


@pytest.mark.asyncio
async def test_register_duplicate_returns_409(client, api_headers):
    first = await client.post("/api/v1/targets", json=_payload(), headers=api_headers)
    assert first.status_code == 201
    second = await client.post("/api/v1/targets", json=_payload(), headers=api_headers)
    assert second.status_code == 409
    err = second.json()["error"]
    assert err["code"] == "duplicate_target"


@pytest.mark.asyncio
async def test_register_unknown_project_returns_400_not_409(client, api_headers):
    missing_project_id = str(uuid.uuid4())
    r = await client.post(
        "/api/v1/targets",
        json=_payload(project_id=missing_project_id),
        headers=api_headers,
    )
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "project_not_found"


@pytest.mark.asyncio
async def test_ensure_default_project_idempotent():
    async with async_session_maker() as session:
        first = await ensure_default_project(session)
        second = await ensure_default_project(session)
    assert first.id == second.id
    assert first.slug == "default"
    assert second.slug == "default"


@pytest.mark.asyncio
async def test_register_invalid_domain_returns_400(client, api_headers):
    r = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="not a valid domain!!!"),
        headers=api_headers,
    )
    assert r.status_code == 400
    assert "error" in r.json()


@pytest.mark.asyncio
async def test_register_missing_api_key_returns_401(client):
    r = await client.post("/api/v1/targets", json=_payload())
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_register_bad_api_key_returns_401(client):
    r = await client.post(
        "/api/v1/targets",
        json=_payload(),
        headers={"X-API-Key": "definitely-wrong"},
    )
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_register_private_ip_without_flag_returns_400(client, api_headers):
    r = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="10.0.0.1", display_name="Private"),
        headers=api_headers,
    )
    assert r.status_code == 400
    assert "error" in r.json()


@pytest.mark.asyncio
async def test_get_target_by_id_persistence(client, api_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="persist.example", display_name="Persist"),
        headers=api_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    fetched = await client.get(f"/api/v1/targets/{target_id}", headers=api_headers)
    assert fetched.status_code == 200
    body = fetched.json()
    assert body["id"] == target_id
    assert body["identifier"] == "persist.example"
    assert body["display_name"] == "Persist"


@pytest.mark.asyncio
async def test_list_targets_pagination(client, api_headers):
    for i in range(3):
        r = await client.post(
            "/api/v1/targets",
            json=_payload(
                identifier=f"page{i}.example.com",
                display_name=f"Page {i}",
            ),
            headers=api_headers,
        )
        assert r.status_code == 201

    page = await client.get(
        "/api/v1/targets",
        params={"limit": 2, "offset": 0},
        headers=api_headers,
    )
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 3
    assert body["limit"] == 2
    assert body["offset"] == 0
    assert len(body["items"]) == 2

    page2 = await client.get(
        "/api/v1/targets",
        params={"limit": 2, "offset": 2},
        headers=api_headers,
    )
    assert page2.status_code == 200
    body2 = page2.json()
    assert body2["total"] == 3
    assert len(body2["items"]) == 1

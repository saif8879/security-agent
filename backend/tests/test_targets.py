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
    assert body["name"] == "Example"
    assert body["environment"] == "development"
    assert body["description"] is None
    assert body["allow_private_network"] is False
    assert body["is_active"] is True
    assert "id" in body
    assert "project_id" in body


@pytest.mark.asyncio
async def test_register_with_name_environment_description(client, operator_headers):
    r = await client.post(
        "/api/v1/targets",
        json=_payload(
            identifier="named.example.com",
            name="Named Target",
            display_name=None,
            environment="staging",
            description="Staging edge",
        ),
        headers=operator_headers,
    )
    assert r.status_code == 201
    body = r.json()
    assert body["name"] == "Named Target"
    assert body["display_name"] == "Named Target"
    assert body["environment"] == "staging"
    assert body["description"] == "Staging edge"


@pytest.mark.asyncio
async def test_register_rejects_missing_name_and_display_name(client, operator_headers):
    payload = _payload(identifier="noname.example.com")
    del payload["display_name"]
    r = await client.post("/api/v1/targets", json=payload, headers=operator_headers)
    assert r.status_code == 422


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


@pytest.mark.asyncio
async def test_patch_target_updates_fields(client, operator_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="patch.example.com", display_name="Before"),
        headers=operator_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    patched = await client.patch(
        f"/api/v1/targets/{target_id}",
        json={
            "name": "After",
            "description": "Updated desc",
            "environment": "production",
            "allow_private_network": True,
        },
        headers=operator_headers,
    )
    assert patched.status_code == 200
    body = patched.json()
    assert body["name"] == "After"
    assert body["display_name"] == "After"
    assert body["description"] == "Updated desc"
    assert body["environment"] == "production"
    assert body["allow_private_network"] is True


@pytest.mark.asyncio
async def test_patch_target_viewer_forbidden(client, operator_headers, viewer_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="patch-viewer.example.com"),
        headers=operator_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    r = await client.patch(
        f"/api/v1/targets/{target_id}",
        json={"description": "nope"},
        headers=viewer_headers,
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_soft_delete_admin_sets_inactive(client, admin_headers, operator_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="delete.example.com"),
        headers=operator_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    deleted = await client.delete(
        f"/api/v1/targets/{target_id}",
        headers=admin_headers,
    )
    assert deleted.status_code == 204

    fetched = await client.get(
        f"/api/v1/targets/{target_id}",
        headers=admin_headers,
    )
    assert fetched.status_code == 200
    assert fetched.json()["is_active"] is False


@pytest.mark.asyncio
async def test_soft_delete_operator_forbidden(client, operator_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="delete-op.example.com"),
        headers=operator_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    r = await client.delete(
        f"/api/v1/targets/{target_id}",
        headers=operator_headers,
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_list_excludes_inactive_by_default(
    client, admin_headers, operator_headers, viewer_headers
):
    active = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="active.example.com"),
        headers=operator_headers,
    )
    inactive = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="inactive.example.com"),
        headers=operator_headers,
    )
    assert active.status_code == 201
    assert inactive.status_code == 201
    inactive_id = inactive.json()["id"]

    deleted = await client.delete(
        f"/api/v1/targets/{inactive_id}",
        headers=admin_headers,
    )
    assert deleted.status_code == 204

    listed = await client.get("/api/v1/targets", headers=viewer_headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["identifier"] == "active.example.com"
    assert all(item["is_active"] for item in body["items"])


@pytest.mark.asyncio
async def test_list_include_inactive_operator(
    client, admin_headers, operator_headers
):
    active = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="keep.example.com"),
        headers=operator_headers,
    )
    inactive = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="gone.example.com"),
        headers=operator_headers,
    )
    assert active.status_code == 201
    assert inactive.status_code == 201

    deleted = await client.delete(
        f"/api/v1/targets/{inactive.json()['id']}",
        headers=admin_headers,
    )
    assert deleted.status_code == 204

    listed = await client.get(
        "/api/v1/targets",
        params={"include_inactive": True},
        headers=operator_headers,
    )
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] == 2
    ids = {item["identifier"] for item in body["items"]}
    assert ids == {"keep.example.com", "gone.example.com"}


@pytest.mark.asyncio
async def test_list_include_inactive_viewer_forbidden(client, viewer_headers):
    r = await client.get(
        "/api/v1/targets",
        params={"include_inactive": True},
        headers=viewer_headers,
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_patch_is_active_false_soft_deactivates(client, operator_headers):
    created = await client.post(
        "/api/v1/targets",
        json=_payload(identifier="patch-inactive.example.com"),
        headers=operator_headers,
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    patched = await client.patch(
        f"/api/v1/targets/{target_id}",
        json={"is_active": False},
        headers=operator_headers,
    )
    assert patched.status_code == 200
    assert patched.json()["is_active"] is False

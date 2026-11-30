"""Target scope registration API tests (Task 4)."""

from __future__ import annotations

import uuid

import pytest


def _target_payload(**overrides):
    base = {
        "target_type": "domain",
        "identifier": "example.com",
        "display_name": "Example",
        "scope_metadata": {},
        "allow_private_network": False,
    }
    base.update(overrides)
    return base


def _scope_payload(**overrides):
    base = {
        "scope_type": "domain",
        "scope_value": "example.com",
        "permission": "passive",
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


@pytest.mark.asyncio
async def test_post_scope_domain_success(client, operator_headers):
    target = await _create_target(
        client, operator_headers, identifier="scope-domain.example.com"
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_value="Scope-Domain.Example.COM."),
        headers=operator_headers,
    )
    assert r.status_code == 201
    body = r.json()
    assert body["target_id"] == target["id"]
    assert body["scope_type"] == "domain"
    assert body["scope_value"] == "scope-domain.example.com"
    assert body["permission"] == "passive"
    assert "id" in body
    assert "created_at" in body


@pytest.mark.asyncio
async def test_post_scope_ip_and_cidr_canonicalized(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="public.example.com",
        display_name="Public",
    )

    ip_r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(
            scope_type="ip",
            scope_value="8.8.8.8",
            permission="active",
        ),
        headers=operator_headers,
    )
    assert ip_r.status_code == 201
    assert ip_r.json()["scope_value"] == "8.8.8.8"
    assert ip_r.json()["permission"] == "active"

    cidr_r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(
            scope_type="cidr",
            scope_value="8.8.8.0/24",
        ),
        headers=operator_headers,
    )
    assert cidr_r.status_code == 201
    assert cidr_r.json()["scope_value"] == "8.8.8.0/24"


@pytest.mark.asyncio
async def test_post_scope_hostname_and_repository(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        target_type="repository",
        identifier="org/app",
        display_name="App Repo",
    )

    host_r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(
            scope_type="hostname",
            scope_value="api.Example.COM",
        ),
        headers=operator_headers,
    )
    assert host_r.status_code == 201
    assert host_r.json()["scope_value"] == "api.example.com"

    repo_r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(
            scope_type="repository",
            scope_value="org/app",
            permission="active",
        ),
        headers=operator_headers,
    )
    assert repo_r.status_code == 201
    assert repo_r.json()["scope_value"] == "org/app"


@pytest.mark.asyncio
async def test_post_scope_rejects_private_ip_without_flag(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="no-private.example.com",
        allow_private_network=False,
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="ip", scope_value="10.0.0.5"),
        headers=operator_headers,
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_scope"


@pytest.mark.asyncio
async def test_post_scope_rejects_metadata_without_flag(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="no-meta.example.com",
        allow_private_network=False,
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="ip", scope_value="169.254.169.254"),
        headers=operator_headers,
    )
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "invalid_scope"
    assert "metadata" in err["message"].lower()


@pytest.mark.asyncio
async def test_post_scope_allows_private_and_metadata_with_flag(
    client, operator_headers
):
    target = await _create_target(
        client,
        operator_headers,
        identifier="internal.example.com",
        allow_private_network=True,
    )
    private = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="ip", scope_value="10.0.0.5"),
        headers=operator_headers,
    )
    assert private.status_code == 201
    assert private.json()["scope_value"] == "10.0.0.5"

    meta = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="ip", scope_value="169.254.169.254"),
        headers=operator_headers,
    )
    assert meta.status_code == 201
    assert meta.json()["scope_value"] == "169.254.169.254"


@pytest.mark.asyncio
async def test_post_scope_rejects_private_cidr_without_flag(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="cidr-block.example.com",
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="cidr", scope_value="10.0.0.0/8"),
        headers=operator_headers,
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_scope"


@pytest.mark.asyncio
async def test_post_scope_invalid_value_returns_400(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="bad-scope.example.com",
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_type="ip", scope_value="not-an-ip"),
        headers=operator_headers,
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_scope"


@pytest.mark.asyncio
async def test_post_scope_missing_target_returns_404(client, operator_headers):
    missing = str(uuid.uuid4())
    r = await client.post(
        f"/api/v1/targets/{missing}/scopes",
        json=_scope_payload(),
        headers=operator_headers,
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "target_not_found"


@pytest.mark.asyncio
async def test_post_scope_inactive_target_returns_400(
    client, admin_headers, operator_headers
):
    target = await _create_target(
        client,
        operator_headers,
        identifier="inactive-scope.example.com",
    )
    deleted = await client.delete(
        f"/api/v1/targets/{target['id']}",
        headers=admin_headers,
    )
    assert deleted.status_code == 204

    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_value="inactive-scope.example.com"),
        headers=operator_headers,
    )
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "target_inactive"
    assert "inactive" in err["message"].lower()


@pytest.mark.asyncio
async def test_post_scope_viewer_forbidden(client, operator_headers, viewer_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="viewer-post.example.com",
    )
    r = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_value="viewer-post.example.com"),
        headers=viewer_headers,
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_post_scope_duplicate_returns_409(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="dup-scope.example.com",
    )
    first = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_value="dup-scope.example.com"),
        headers=operator_headers,
    )
    assert first.status_code == 201
    second = await client.post(
        f"/api/v1/targets/{target['id']}/scopes",
        json=_scope_payload(scope_value="DUP-SCOPE.EXAMPLE.COM"),
        headers=operator_headers,
    )
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "duplicate_scope"


@pytest.mark.asyncio
async def test_get_scopes_paginated(client, operator_headers, viewer_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="list-scopes.example.com",
    )
    for i in range(3):
        r = await client.post(
            f"/api/v1/targets/{target['id']}/scopes",
            json=_scope_payload(scope_value=f"host{i}.list-scopes.example.com"),
            headers=operator_headers,
        )
        assert r.status_code == 201

    page = await client.get(
        f"/api/v1/targets/{target['id']}/scopes",
        params={"limit": 2, "offset": 0},
        headers=viewer_headers,
    )
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 3
    assert body["limit"] == 2
    assert body["offset"] == 0
    assert len(body["items"]) == 2

    page2 = await client.get(
        f"/api/v1/targets/{target['id']}/scopes",
        params={"limit": 2, "offset": 2},
        headers=viewer_headers,
    )
    assert page2.status_code == 200
    body2 = page2.json()
    assert body2["total"] == 3
    assert len(body2["items"]) == 1


@pytest.mark.asyncio
async def test_get_scopes_missing_target_returns_404(client, viewer_headers):
    missing = str(uuid.uuid4())
    r = await client.get(
        f"/api/v1/targets/{missing}/scopes",
        headers=viewer_headers,
    )
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "target_not_found"


@pytest.mark.asyncio
async def test_get_scopes_unauthenticated_returns_401(client, operator_headers):
    target = await _create_target(
        client,
        operator_headers,
        identifier="unauth-scopes.example.com",
    )
    r = await client.get(f"/api/v1/targets/{target['id']}/scopes")
    assert r.status_code == 401

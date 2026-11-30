"""Pagination contract and error-shape tests for list APIs (Task 9)."""

from __future__ import annotations

import pytest


@pytest.mark.asyncio
async def test_findings_requires_api_key(client):
    r = await client.get("/api/v1/findings")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_scans_requires_api_key(client):
    r = await client.get("/api/v1/scans")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_agents_requires_api_key(client):
    r = await client.get("/api/v1/agents")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_findings_empty(client, api_headers):
    r = await client.get("/api/v1/findings", headers=api_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == []
    assert body["total"] == 0
    assert "limit" in body and "offset" in body


@pytest.mark.asyncio
async def test_scans_empty(client, api_headers):
    r = await client.get("/api/v1/scans", headers=api_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == []
    assert body["total"] == 0
    assert "limit" in body and "offset" in body


@pytest.mark.asyncio
async def test_agents_empty(client, api_headers):
    r = await client.get("/api/v1/agents", headers=api_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == []
    assert body["total"] == 0
    assert "limit" in body and "offset" in body


@pytest.mark.asyncio
async def test_list_pagination_defaults(client, api_headers):
    r = await client.get("/api/v1/findings", headers=api_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["limit"] == 20
    assert body["offset"] == 0


@pytest.mark.asyncio
async def test_list_pagination_params(client, api_headers):
    r = await client.get(
        "/api/v1/scans",
        params={"limit": 5, "offset": 10},
        headers=api_headers,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["limit"] == 5
    assert body["offset"] == 10
    assert body["items"] == []
    assert body["total"] == 0


@pytest.mark.asyncio
async def test_app_error_json_shape(client, api_headers):
    """AppError responses use {error: {code, message}} (via target not found)."""
    r = await client.get(
        "/api/v1/targets/00000000-0000-0000-0000-000000000001",
        headers=api_headers,
    )
    assert r.status_code == 404
    body = r.json()
    assert "error" in body
    assert set(body["error"].keys()) == {"code", "message"}
    assert body["error"]["code"] == "target_not_found"
    assert isinstance(body["error"]["message"], str)
    assert body["error"]["message"]

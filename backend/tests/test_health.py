import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.main import app


@pytest.mark.asyncio
async def test_health_liveness():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"
    assert r.json()["service"] == "hermes-security-api"


@pytest.mark.asyncio
async def test_health_database():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health/database")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"
    assert r.json()["dependency"] == "database"


@pytest.mark.asyncio
async def test_health_redis():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health/redis")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"
    assert r.json()["dependency"] == "redis"

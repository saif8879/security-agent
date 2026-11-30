from fastapi import APIRouter
from fastapi.responses import JSONResponse

from backend.app.core.db import check_database
from backend.app.core.redis import redis_ping

router = APIRouter(tags=["health"])


@router.get("/health")
async def health():
    return {"status": "healthy", "service": "hermes-security-api"}


@router.get("/health/database")
async def health_database():
    try:
        await check_database()
        return {"status": "healthy", "dependency": "database"}
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "dependency": "database",
                "detail": str(exc),
            },
        )


@router.get("/health/redis")
async def health_redis():
    try:
        await redis_ping()
        return {"status": "healthy", "dependency": "redis"}
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "dependency": "redis",
                "detail": str(exc),
            },
        )

from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.app.api import agents as agents_api
from backend.app.api import authorization as authorization_api
from backend.app.api import findings as findings_api
from backend.app.api import health as health_api
from backend.app.api import scans as scans_api
from backend.app.api import scopes as scopes_api
from backend.app.api import targets as targets_api
from backend.app.core.db import async_session_maker
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.logging import configure_logging
from backend.app.core.redis import close_redis
from backend.app.services.bootstrap import ensure_default_project
from backend.app.services.scan_profile_bootstrap import ensure_default_passive_profile


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    async with async_session_maker() as session:
        await ensure_default_project(session)
        await ensure_default_passive_profile(session)
    yield
    await close_redis()


app = FastAPI(
    title="Hermes Security API",
    description="AI-powered Cybersecurity Operations Platform",
    version="0.1.0",
    lifespan=lifespan,
)
register_exception_handlers(app)
app.include_router(health_api.router)
app.include_router(targets_api.router)
app.include_router(scopes_api.router)
app.include_router(authorization_api.router)
app.include_router(findings_api.router)
app.include_router(scans_api.router)
app.include_router(agents_api.router)


@app.get("/")
async def root():
    return {
        "name": "Hermes Security",
        "version": "0.1.0",
        "status": "running",
    }

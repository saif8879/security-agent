from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.app.api import health as health_api
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.logging import configure_logging
from backend.app.core.redis import close_redis


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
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


@app.get("/")
async def root():
    return {
        "name": "Hermes Security",
        "version": "0.1.0",
        "status": "running",
    }

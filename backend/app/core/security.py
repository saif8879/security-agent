import hmac

from fastapi import Header, HTTPException, status

from backend.app.core.config import get_settings


async def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    settings = get_settings()
    if x_api_key is None or not hmac.compare_digest(x_api_key, settings.hermes_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )

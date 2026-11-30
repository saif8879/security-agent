"""API key authentication and role-based access control."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, Header, HTTPException, status

from backend.app.core.config import get_settings

Role = Literal["admin", "operator", "viewer"]


@dataclass(frozen=True, slots=True)
class Actor:
    key_id: str
    role: Role


def _key_digest(api_key: str) -> bytes:
    """SHA-256 digest so compare_digest always sees equal-length inputs."""
    return hashlib.sha256(api_key.encode("utf-8")).digest()


def _key_fingerprint(api_key: str) -> str:
    """Stable short fingerprint — never store or return the raw key."""
    return _key_digest(api_key).hex()[:16]


def _resolve_actor(api_key: str) -> Actor | None:
    """Match ``api_key`` against the configured map.

    Approach: hash each key to a fixed-length digest, then iterate every
    configured entry with ``hmac.compare_digest`` (no early return on match)
    so timing does not leak which key matched or key length. Last match
    wins if duplicates exist (keys should be unique).
    """
    settings = get_settings()
    candidate = _key_digest(api_key)
    matched: Actor | None = None
    for configured_key, role in settings.api_key_role_map().items():
        if hmac.compare_digest(candidate, _key_digest(configured_key)):
            matched = Actor(key_id=_key_fingerprint(configured_key), role=role)  # type: ignore[arg-type]
    return matched


async def require_actor(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> Actor:
    if x_api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    actor = _resolve_actor(x_api_key)
    if actor is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    return actor


def require_roles(*roles: str):
    """Dependency factory: require authenticated actor with one of ``roles``."""
    allowed = frozenset(roles)

    async def _require(actor: Actor = Depends(require_actor)) -> Actor:
        if actor.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role for this operation",
            )
        return actor

    return _require


async def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Backward-compatible auth: any configured key (any role) is accepted."""
    await require_actor(x_api_key)

"""Ensure the default-passive scan profile exists at startup."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.enums import ScanMode
from backend.app.models.scan_profile import ScanProfile

DEFAULT_PASSIVE_NAME = "default-passive"
DEFAULT_PASSIVE_RATE_LIMIT = 30
DEFAULT_PASSIVE_TIMEOUT_SECONDS = 60


async def ensure_default_passive_profile(session: AsyncSession) -> ScanProfile:
    result = await session.execute(
        select(ScanProfile).where(ScanProfile.name == DEFAULT_PASSIVE_NAME)
    )
    profile = result.scalar_one_or_none()
    if profile:
        return profile

    profile = ScanProfile(
        name=DEFAULT_PASSIVE_NAME,
        description="Conservative default passive scan profile",
        scan_mode=ScanMode.passive,
        rate_limit=DEFAULT_PASSIVE_RATE_LIMIT,
        timeout_seconds=DEFAULT_PASSIVE_TIMEOUT_SECONDS,
        enabled=True,
    )
    session.add(profile)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        result = await session.execute(
            select(ScanProfile).where(ScanProfile.name == DEFAULT_PASSIVE_NAME)
        )
        return result.scalar_one()
    await session.refresh(profile)
    return profile

"""Findings list API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_api_key
from backend.app.models.security_finding import SecurityFinding
from backend.app.schemas.common import PaginatedResponse
from backend.app.schemas.finding import FindingRead

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])

_MAX_LIMIT = 100


@router.get(
    "",
    response_model=PaginatedResponse[FindingRead],
    dependencies=[Depends(require_api_key)],
)
async def list_findings(
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[FindingRead]:
    total = (
        await session.execute(select(func.count()).select_from(SecurityFinding))
    ).scalar_one()
    result = await session.execute(
        select(SecurityFinding)
        .order_by(SecurityFinding.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list(result.scalars().all())
    return PaginatedResponse(
        items=[FindingRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )

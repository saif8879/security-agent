"""Agents list API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_api_key
from backend.app.models.security_agent import SecurityAgent
from backend.app.schemas.agent import AgentRead
from backend.app.schemas.common import PaginatedResponse

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])

_MAX_LIMIT = 100


@router.get(
    "",
    response_model=PaginatedResponse[AgentRead],
    dependencies=[Depends(require_api_key)],
)
async def list_agents(
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[AgentRead]:
    total = (
        await session.execute(select(func.count()).select_from(SecurityAgent))
    ).scalar_one()
    result = await session.execute(
        select(SecurityAgent)
        .order_by(SecurityAgent.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list(result.scalars().all())
    return PaginatedResponse(
        items=[AgentRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )

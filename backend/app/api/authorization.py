"""Authorization check and decision listing APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_roles
from backend.app.core.redis import get_redis
from backend.app.core.security import Actor
from backend.app.models.authorization_decision import AuthorizationDecision
from backend.app.models.enums import DecisionVerdict
from backend.app.schemas.authorization import (
    AuthorizationCheckRequest,
    AuthorizationCheckResponse,
    AuthorizationDecisionRead,
)
from backend.app.schemas.common import PaginatedResponse
from backend.app.services.policy_engine import check_authorization

router = APIRouter(prefix="/api/v1/authorization", tags=["authorization"])

_MAX_LIMIT = 100


@router.post(
    "/check",
    response_model=AuthorizationCheckResponse,
)
async def authorization_check(
    body: AuthorizationCheckRequest,
    session: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    actor: Actor = Depends(require_roles("admin", "operator")),
) -> AuthorizationCheckResponse:
    result = await check_authorization(
        session,
        redis,
        actor=actor,
        target_id=body.target_id,
        action=body.action,
        requested_scope=body.requested_scope,
        scan_profile_id=body.scan_profile_id,
    )
    # Policy engine only flushes; commit so AuthorizationDecision survives
    # the request-scoped session close (Task 6 review note).
    await session.commit()

    return AuthorizationCheckResponse(
        decision=(
            DecisionVerdict.allowed if result.allowed else DecisionVerdict.denied
        ),
        reason=result.reason,
        decision_id=result.decision_id,
    )


@router.get(
    "/decisions",
    response_model=PaginatedResponse[AuthorizationDecisionRead],
    dependencies=[Depends(require_roles("admin", "operator", "viewer"))],
)
async def list_authorization_decisions(
    target_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[AuthorizationDecisionRead]:
    filters = []
    if target_id is not None:
        filters.append(AuthorizationDecision.target_id == target_id)

    count_stmt = select(func.count()).select_from(AuthorizationDecision)
    list_stmt = select(AuthorizationDecision).order_by(
        AuthorizationDecision.created_at.desc()
    )
    if filters:
        count_stmt = count_stmt.where(*filters)
        list_stmt = list_stmt.where(*filters)

    list_stmt = list_stmt.limit(limit).offset(offset)

    total = (await session.execute(count_stmt)).scalar_one()
    result = await session.execute(list_stmt)
    items = list(result.scalars().all())
    return PaginatedResponse(
        items=[AuthorizationDecisionRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )

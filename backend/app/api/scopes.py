"""Target scope registration and listing APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_roles
from backend.app.core.exceptions import AppError
from backend.app.models.security_target import SecurityTarget
from backend.app.models.target_scope import TargetScope
from backend.app.schemas.common import PaginatedResponse
from backend.app.schemas.scope import ScopeCreate, ScopeRead
from backend.app.services.scope_validation import (
    ScopeValidationError,
    canonicalize_scope_value,
)

router = APIRouter(prefix="/api/v1/targets", tags=["scopes"])

_MAX_LIMIT = 100
_PG_UNIQUE_VIOLATION = "23505"
_SCOPE_UNIQUE_CONSTRAINT = "uq_target_scopes_target_type_value"


def _integrity_sqlstate(exc: IntegrityError) -> str | None:
    orig = getattr(exc, "orig", None)
    while orig is not None:
        code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
        if code:
            return str(code)
        orig = getattr(orig, "__cause__", None)
    return None


def _is_unique_violation(exc: IntegrityError) -> bool:
    if _integrity_sqlstate(exc) == _PG_UNIQUE_VIOLATION:
        return True
    msg = str(getattr(exc, "orig", None) or exc).lower()
    return _SCOPE_UNIQUE_CONSTRAINT in msg or (
        "unique" in msg and "violat" in msg
    )


async def _get_target_or_404(
    session: AsyncSession, target_id: uuid.UUID
) -> SecurityTarget:
    target = await session.get(SecurityTarget, target_id)
    if target is None:
        raise AppError("target not found", status_code=404, code="target_not_found")
    return target


@router.post(
    "/{target_id}/scopes",
    response_model=ScopeRead,
    status_code=201,
    dependencies=[Depends(require_roles("admin", "operator"))],
)
async def create_scope(
    target_id: uuid.UUID,
    body: ScopeCreate,
    session: AsyncSession = Depends(get_db),
) -> TargetScope:
    target = await _get_target_or_404(session, target_id)
    if not target.is_active:
        raise AppError(
            "cannot add scopes to an inactive target",
            status_code=400,
            code="target_inactive",
        )

    try:
        canonical = canonicalize_scope_value(
            body.scope_type,
            body.scope_value,
            allow_private_network=target.allow_private_network,
        )
    except ScopeValidationError as exc:
        raise AppError(str(exc), status_code=400, code="invalid_scope") from exc

    scope = TargetScope(
        target_id=target.id,
        scope_type=body.scope_type,
        scope_value=canonical,
        permission=body.permission,
    )
    session.add(scope)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        if not _is_unique_violation(exc):
            raise
        raise AppError(
            "scope already exists for this target",
            status_code=409,
            code="duplicate_scope",
        ) from exc

    await session.refresh(scope)
    return scope


@router.get(
    "/{target_id}/scopes",
    response_model=PaginatedResponse[ScopeRead],
    dependencies=[Depends(require_roles("admin", "operator", "viewer"))],
)
async def list_scopes(
    target_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[ScopeRead]:
    await _get_target_or_404(session, target_id)

    count_stmt = (
        select(func.count())
        .select_from(TargetScope)
        .where(TargetScope.target_id == target_id)
    )
    list_stmt = (
        select(TargetScope)
        .where(TargetScope.target_id == target_id)
        .order_by(TargetScope.created_at.desc())
        .limit(limit)
        .offset(offset)
    )

    total = (await session.execute(count_stmt)).scalar_one()
    result = await session.execute(list_stmt)
    items = list(result.scalars().all())
    return PaginatedResponse(
        items=[ScopeRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )

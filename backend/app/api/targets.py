"""Target registration and listing APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_roles
from backend.app.core.exceptions import AppError
from backend.app.core.redis import get_redis
from backend.app.models.audit_log import AuditLog
from backend.app.models.enums import AuditDecision, Environment
from backend.app.models.project import Project
from backend.app.models.security_target import SecurityTarget
from backend.app.schemas.common import PaginatedResponse
from backend.app.schemas.target import TargetCreate, TargetRead
from backend.app.services.bootstrap import ensure_default_project
from backend.app.services.target_authorization import authorize_target_registration

router = APIRouter(prefix="/api/v1/targets", tags=["targets"])

_MAX_LIMIT = 100
_PG_UNIQUE_VIOLATION = "23505"
_PG_FOREIGN_KEY_VIOLATION = "23503"
_TARGET_UNIQUE_CONSTRAINT = "uq_security_targets_project_type_identifier"


def _integrity_sqlstate(exc: IntegrityError) -> str | None:
    """Best-effort Postgres SQLSTATE from a wrapped IntegrityError."""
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
    return _TARGET_UNIQUE_CONSTRAINT in msg or "unique" in msg and "violat" in msg


def _is_fk_violation(exc: IntegrityError) -> bool:
    if _integrity_sqlstate(exc) == _PG_FOREIGN_KEY_VIOLATION:
        return True
    msg = str(getattr(exc, "orig", None) or exc).lower()
    return "foreign key" in msg


@router.post(
    "",
    response_model=TargetRead,
    status_code=201,
    dependencies=[Depends(require_roles("admin", "operator"))],
)
async def create_target(
    body: TargetCreate,
    session: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> SecurityTarget:
    if body.project_id is None:
        project = await ensure_default_project(session)
        project_id = project.id
    else:
        project_id = body.project_id
        project = (
            await session.execute(select(Project).where(Project.id == project_id))
        ).scalar_one_or_none()
        if project is None:
            raise AppError(
                "project not found",
                status_code=400,
                code="project_not_found",
            )

    auth = await authorize_target_registration(
        session,
        redis,
        project_id=project_id,
        target_type=body.target_type,
        identifier=body.identifier,
        allow_private_network=body.allow_private_network,
    )

    if not auth.allowed:
        if "rate limit" in auth.reason.lower():
            await session.commit()
            raise AppError(auth.reason, status_code=429, code="rate_limit_exceeded")
        await session.commit()
        raise AppError(auth.reason, status_code=400, code="invalid_target")

    target = SecurityTarget(
        project_id=project_id,
        target_type=body.target_type,
        identifier=auth.reason,  # canonical identifier
        name=body.display_name,
        display_name=body.display_name,
        environment=Environment.development,
        scope_metadata=body.scope_metadata,
        allow_private_network=body.allow_private_network,
        is_active=True,
    )
    session.add(target)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        if _is_fk_violation(exc):
            raise AppError(
                "project not found",
                status_code=400,
                code="project_not_found",
            ) from exc
        if not _is_unique_violation(exc):
            raise
        session.add(
            AuditLog(
                project_id=project_id,
                actor="api_key",
                action="target_register",
                resource_type="security_target",
                resource_id=auth.reason,
                decision=AuditDecision.deny,
                details={
                    "reason": "duplicate_target",
                    "target_type": body.target_type.value,
                    "identifier": auth.reason,
                },
            )
        )
        await session.commit()
        raise AppError(
            "target already exists for this project",
            status_code=409,
            code="duplicate_target",
        ) from exc
    await session.refresh(target)
    return target


@router.get(
    "",
    response_model=PaginatedResponse[TargetRead],
    dependencies=[Depends(require_roles("admin", "operator", "viewer"))],
)
async def list_targets(
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[TargetRead]:
    total = (
        await session.execute(select(func.count()).select_from(SecurityTarget))
    ).scalar_one()
    result = await session.execute(
        select(SecurityTarget)
        .order_by(SecurityTarget.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list(result.scalars().all())
    return PaginatedResponse(
        items=[TargetRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{target_id}",
    response_model=TargetRead,
    dependencies=[Depends(require_roles("admin", "operator", "viewer"))],
)
async def get_target(
    target_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
) -> SecurityTarget:
    target = await session.get(SecurityTarget, target_id)
    if target is None:
        raise AppError("target not found", status_code=404, code="target_not_found")
    return target

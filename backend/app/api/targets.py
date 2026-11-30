"""Target registration and listing APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_db, require_roles
from backend.app.core.exceptions import AppError
from backend.app.core.redis import get_redis
from backend.app.core.security import Actor
from backend.app.models.audit_log import AuditLog
from backend.app.models.enums import AuditDecision
from backend.app.models.project import Project
from backend.app.models.security_target import SecurityTarget
from backend.app.schemas.common import PaginatedResponse
from backend.app.schemas.target import TargetCreate, TargetPatch, TargetRead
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


async def _get_target_or_404(
    session: AsyncSession, target_id: uuid.UUID
) -> SecurityTarget:
    target = await session.get(SecurityTarget, target_id)
    if target is None:
        raise AppError("target not found", status_code=404, code="target_not_found")
    return target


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

    # Validator guarantees name and display_name are both set.
    assert body.name is not None and body.display_name is not None

    target = SecurityTarget(
        project_id=project_id,
        target_type=body.target_type,
        identifier=auth.reason,  # canonical identifier
        name=body.name,
        display_name=body.display_name,
        environment=body.environment,
        description=body.description,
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
)
async def list_targets(
    limit: int = Query(default=20, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    include_inactive: bool = Query(default=False),
    actor: Actor = Depends(require_roles("admin", "operator", "viewer")),
    session: AsyncSession = Depends(get_db),
) -> PaginatedResponse[TargetRead]:
    if include_inactive and actor.role not in ("admin", "operator"):
        raise AppError(
            "Insufficient role for this operation",
            status_code=403,
            code="forbidden",
        )

    filters = []
    if not include_inactive:
        filters.append(SecurityTarget.is_active.is_(True))

    count_stmt = select(func.count()).select_from(SecurityTarget)
    list_stmt = select(SecurityTarget).order_by(SecurityTarget.created_at.desc())
    if filters:
        count_stmt = count_stmt.where(*filters)
        list_stmt = list_stmt.where(*filters)

    total = (await session.execute(count_stmt)).scalar_one()
    result = await session.execute(list_stmt.limit(limit).offset(offset))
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
    return await _get_target_or_404(session, target_id)


@router.patch(
    "/{target_id}",
    response_model=TargetRead,
    dependencies=[Depends(require_roles("admin", "operator"))],
)
async def patch_target(
    target_id: uuid.UUID,
    body: TargetPatch,
    session: AsyncSession = Depends(get_db),
) -> SecurityTarget:
    target = await _get_target_or_404(session, target_id)
    data = body.model_dump(exclude_unset=True)

    if "name" in data and data["name"] is not None:
        target.name = data["name"]
        target.display_name = data["name"]
    if "description" in data:
        target.description = data["description"]
    if "environment" in data and data["environment"] is not None:
        target.environment = data["environment"]
    if "allow_private_network" in data and data["allow_private_network"] is not None:
        target.allow_private_network = data["allow_private_network"]
    if "is_active" in data and data["is_active"] is not None:
        target.is_active = data["is_active"]

    await session.commit()
    await session.refresh(target)
    return target


@router.delete(
    "/{target_id}",
    status_code=204,
    dependencies=[Depends(require_roles("admin"))],
)
async def delete_target(
    target_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
) -> Response:
    target = await _get_target_or_404(session, target_id)
    target.is_active = False
    await session.commit()
    return Response(status_code=204)

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.project import Project


async def ensure_default_project(session: AsyncSession) -> Project:
    result = await session.execute(select(Project).where(Project.slug == "default"))
    project = result.scalar_one_or_none()
    if project:
        return project
    project = Project(name="Default Project", slug="default")
    session.add(project)
    try:
        await session.commit()
    except IntegrityError:
        # Concurrent worker won the insert race; reuse the existing row.
        await session.rollback()
        result = await session.execute(select(Project).where(Project.slug == "default"))
        return result.scalar_one()
    await session.refresh(project)
    return project

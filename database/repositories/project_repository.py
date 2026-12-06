"""Repository implementations for NEA persistence entities."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import ProjectModel
from database.repositories.base import BaseRepository


class ProjectRepository(BaseRepository[ProjectModel]):
    """Repository managing isolated Network Project records."""

    def __init__(self, session: Session) -> None:
        super().__init__(session, ProjectModel)

    def get_by_name(self, name: str) -> ProjectModel | None:
        """Fetch a project by exact unique name."""
        stmt = select(ProjectModel).where(ProjectModel.name == name)
        return self._session.scalars(stmt).first()

    def list_projects(self, *, include_archived: bool = False) -> list[ProjectModel]:
        """List projects ordered by most recently updated first."""
        stmt = select(ProjectModel)
        if not include_archived:
            stmt = stmt.where(ProjectModel.status == "active")
        stmt = stmt.order_by(ProjectModel.updated_at.desc(), ProjectModel.name.asc())
        return list(self._session.scalars(stmt).all())

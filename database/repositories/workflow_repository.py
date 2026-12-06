"""Repository managing durable workflow state and workflow event logs."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import WorkflowEventModel, WorkflowModel
from database.repositories.base import BaseRepository


class WorkflowRepository(BaseRepository[WorkflowModel]):
    """Repository for persistent workflows and immutable workflow events."""

    def __init__(self, session: Session) -> None:
        super().__init__(session, WorkflowModel)

    def list_by_project(self, project_id: str) -> list[WorkflowModel]:
        """List workflows belonging to a single project ordered newest first."""
        stmt = (
            select(WorkflowModel)
            .where(WorkflowModel.project_id == project_id)
            .order_by(WorkflowModel.updated_at.desc(), WorkflowModel.created_at.desc())
        )
        return list(self._session.scalars(stmt).all())

    def list_recoverable(self) -> list[WorkflowModel]:
        """Return workflows that were active or waiting approval prior to shutdown."""
        stmt = (
            select(WorkflowModel)
            .where(WorkflowModel.status.in_(("RUNNING", "WAITING_APPROVAL")))
            .order_by(WorkflowModel.updated_at.asc())
        )
        return list(self._session.scalars(stmt).all())

    def append_event(self, event: WorkflowEventModel) -> WorkflowEventModel:
        """Persist a new workflow lifecycle event."""
        self._session.add(event)
        self._session.flush()
        return event

    def list_events(self, workflow_id: str) -> list[WorkflowEventModel]:
        """Return chronological lifecycle events for a workflow."""
        stmt = (
            select(WorkflowEventModel)
            .where(WorkflowEventModel.workflow_id == workflow_id)
            .order_by(WorkflowEventModel.created_at.asc())
        )
        return list(self._session.scalars(stmt).all())

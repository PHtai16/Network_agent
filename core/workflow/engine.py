"""Durable 8-state Workflow Engine supporting restart recovery and checkpoints."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.application_services.contracts import WorkflowSummaryDTO
from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import ConflictError, NotFoundError, ValidationError
from database.models import WorkflowEventModel, WorkflowModel, WorkflowTaskModel
from database.repositories import ProjectRepository, WorkflowRepository
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.core.workflow")


class WorkflowStatus(StrEnum):
    """Canonical eight workflow lifecycle states."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    BLOCKED = "BLOCKED"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    FAILED = "FAILED"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


ALLOWED_TRANSITIONS: dict[WorkflowStatus, frozenset[WorkflowStatus]] = {
    WorkflowStatus.PENDING: frozenset({WorkflowStatus.RUNNING, WorkflowStatus.CANCELLED}),
    WorkflowStatus.RUNNING: frozenset(
        {
            WorkflowStatus.PAUSED,
            WorkflowStatus.WAITING_APPROVAL,
            WorkflowStatus.BLOCKED,
            WorkflowStatus.FAILED,
            WorkflowStatus.COMPLETED,
            WorkflowStatus.CANCELLED,
        }
    ),
    WorkflowStatus.PAUSED: frozenset({WorkflowStatus.RUNNING, WorkflowStatus.CANCELLED}),
    WorkflowStatus.WAITING_APPROVAL: frozenset(
        {
            WorkflowStatus.RUNNING,
            WorkflowStatus.PAUSED,
            WorkflowStatus.CANCELLED,
        }
    ),
    WorkflowStatus.BLOCKED: frozenset({WorkflowStatus.RUNNING, WorkflowStatus.CANCELLED}),
    WorkflowStatus.FAILED: frozenset({WorkflowStatus.RUNNING, WorkflowStatus.CANCELLED}),
    WorkflowStatus.COMPLETED: frozenset(),
    WorkflowStatus.CANCELLED: frozenset(),
}


class WorkflowDetailDTO(WorkflowSummaryDTO):
    """Detailed workflow projection including parsed checkpoint state."""

    checkpoint: dict[str, Any] = Field(default_factory=dict)


class WorkflowEventDTO(BaseModel):
    """Immutable workflow lifecycle event projection."""

    id: str
    project_id: str
    workflow_id: str
    event_type: str
    severity: str
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class WorkflowTaskDTO(BaseModel):
    """Dependency-ordered task state projection for a workflow."""

    id: str
    workflow_id: str
    device_id: str | None = None
    name: str
    status: str
    depends_on: list[str] = Field(default_factory=list)
    idempotency_key: str
    retry_count: int = 0
    error_message: str | None = None


class WorkflowService:
    """Layer 3 durable workflow service surviving application restarts."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit_service: AuditLogService,
        redactor: SecretRedactor,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit_service
        self._redactor = redactor
        self._event_bus = event_bus

    def create_workflow(
        self,
        *,
        project_id: str,
        workflow_type: str,
        current_stage: str = "initialized",
        checkpoint: dict[str, Any] | None = None,
        actor: str = "user",
    ) -> WorkflowDetailDTO:
        """Create and persist a new workflow starting in ``PENDING``."""
        cleaned_type = workflow_type.strip()
        if not cleaned_type:
            raise ValidationError("workflow_type must not be empty")

        safe_checkpoint = self._redactor.redact_mapping(checkpoint or {})
        workflow_id = f"wf_{uuid.uuid4().hex[:16]}"
        event_id = f"wev_{uuid.uuid4().hex[:16]}"

        with session_scope(self._session_factory) as session:
            proj_repo = ProjectRepository(session)
            if proj_repo.get_by_id(project_id) is None:
                raise NotFoundError(f"Project '{project_id}' was not found")

            wf_repo = WorkflowRepository(session)
            model = WorkflowModel(
                id=workflow_id,
                project_id=project_id,
                workflow_type=cleaned_type,
                status=WorkflowStatus.PENDING.value,
                current_stage=current_stage.strip() or "initialized",
                checkpoint_json=json.dumps(safe_checkpoint, ensure_ascii=False),
            )
            wf_repo.add(model)
            wf_repo.append_event(
                WorkflowEventModel(
                    id=event_id,
                    project_id=project_id,
                    workflow_id=workflow_id,
                    event_type="workflow.created",
                    severity="INFO",
                    payload_json=json.dumps(
                        {"workflow_type": cleaned_type, "stage": model.current_stage},
                        ensure_ascii=False,
                    ),
                )
            )
            session.flush()
            session.refresh(model)
            detail = self._to_detail(model)

        self._audit.record(
            project_id=project_id,
            actor=actor,
            action="workflow.create",
            resource_type="workflow",
            resource_id=workflow_id,
            outcome="success",
            details={"workflow_type": cleaned_type},
        )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    workflow_id=workflow_id,
                    event_type="workflow.created",
                    severity=EventSeverity.INFO,
                    payload={"workflow_type": cleaned_type, "stage": detail.current_stage},
                )
            )
        return detail

    def get_workflow(self, workflow_id: str) -> WorkflowDetailDTO:
        """Return durable workflow state and checkpoint by ID."""
        with session_scope(self._session_factory) as session:
            repo = WorkflowRepository(session)
            model = repo.get_by_id(workflow_id)
            if model is None:
                raise NotFoundError(f"Workflow '{workflow_id}' was not found")
            return self._to_detail(model)

    def list_project_workflows(self, project_id: str) -> list[WorkflowDetailDTO]:
        """List workflows bound to a single project."""
        with session_scope(self._session_factory) as session:
            proj_repo = ProjectRepository(session)
            if proj_repo.get_by_id(project_id) is None:
                raise NotFoundError(f"Project '{project_id}' was not found")
            wf_repo = WorkflowRepository(session)
            rows = wf_repo.list_by_project(project_id)
            return [self._to_detail(row) for row in rows]

    def transition_workflow(
        self,
        *,
        workflow_id: str,
        target_status: WorkflowStatus,
        current_stage: str | None = None,
        checkpoint_patch: dict[str, Any] | None = None,
        actor: str = "user",
        reason: str = "",
    ) -> WorkflowDetailDTO:
        """Transition a workflow along validated edges and merge checkpoint updates."""
        with session_scope(self._session_factory) as session:
            wf_repo = WorkflowRepository(session)
            model = wf_repo.get_by_id(workflow_id)
            if model is None:
                raise NotFoundError(f"Workflow '{workflow_id}' was not found")

            current_status = WorkflowStatus(model.status)
            allowed = ALLOWED_TRANSITIONS[current_status]
            if target_status not in allowed:
                raise ConflictError(
                    f"Illegal workflow transition from {current_status.value} "
                    f"to {target_status.value}"
                )

            existing_checkpoint = self._parse_checkpoint(
                model.checkpoint_json,
                workflow_id=workflow_id,
            )
            if checkpoint_patch:
                existing_checkpoint.update(self._redactor.redact_mapping(checkpoint_patch))

            model.status = target_status.value
            if current_stage is not None and current_stage.strip():
                model.current_stage = current_stage.strip()
            model.checkpoint_json = json.dumps(existing_checkpoint, ensure_ascii=False)

            event_id = f"wev_{uuid.uuid4().hex[:16]}"
            payload = {
                "from_status": current_status.value,
                "to_status": target_status.value,
                "stage": model.current_stage,
                "reason": reason.strip(),
            }
            wf_repo.append_event(
                WorkflowEventModel(
                    id=event_id,
                    project_id=model.project_id,
                    workflow_id=model.id,
                    event_type="workflow.transitioned",
                    severity="WARNING"
                    if target_status in (WorkflowStatus.BLOCKED, WorkflowStatus.FAILED)
                    else "INFO",
                    payload_json=json.dumps(
                        self._redactor.redact_mapping(payload), ensure_ascii=False
                    ),
                )
            )
            session.flush()
            session.refresh(model)
            detail = self._to_detail(model)

        self._audit.record(
            project_id=detail.project_id,
            actor=actor,
            action="workflow.transition",
            resource_type="workflow",
            resource_id=detail.id,
            outcome="success",
            details={
                "from_status": current_status.value,
                "to_status": target_status.value,
                "stage": detail.current_stage,
            },
        )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=detail.project_id,
                    workflow_id=detail.id,
                    event_type="workflow.transitioned",
                    severity=(
                        EventSeverity.WARNING
                        if target_status in (WorkflowStatus.BLOCKED, WorkflowStatus.FAILED)
                        else EventSeverity.INFO
                    ),
                    payload=self._redactor.redact_mapping(payload),
                )
            )
        return detail

    def list_events(self, workflow_id: str) -> list[WorkflowEventDTO]:
        """List chronological workflow events for a workflow."""
        with session_scope(self._session_factory) as session:
            wf_repo = WorkflowRepository(session)
            if wf_repo.get_by_id(workflow_id) is None:
                raise NotFoundError(f"Workflow '{workflow_id}' was not found")
            rows = wf_repo.list_events(workflow_id)
            return [
                WorkflowEventDTO(
                    id=row.id,
                    project_id=row.project_id,
                    workflow_id=row.workflow_id,
                    event_type=row.event_type,
                    severity=row.severity,
                    payload=self._parse_checkpoint(row.payload_json, workflow_id=workflow_id),
                    created_at=row.created_at,
                )
                for row in rows
            ]

    def list_tasks(self, workflow_id: str) -> list[WorkflowTaskDTO]:
        """List dependency-ordered workflow tasks for ``workflow_id``."""
        with session_scope(self._session_factory) as session:
            wf_repo = WorkflowRepository(session)
            if wf_repo.get_by_id(workflow_id) is None:
                raise NotFoundError(f"Workflow '{workflow_id}' was not found")
            rows = session.scalars(
                select(WorkflowTaskModel)
                .where(WorkflowTaskModel.workflow_id == workflow_id)
                .order_by(WorkflowTaskModel.name.asc(), WorkflowTaskModel.id.asc())
            ).all()
            return [
                WorkflowTaskDTO(
                    id=row.id,
                    workflow_id=row.workflow_id,
                    device_id=row.device_id,
                    name=row.name,
                    status=row.status,
                    depends_on=list(json.loads(row.depends_on_json)),
                    idempotency_key=row.idempotency_key,
                    retry_count=row.retry_count,
                    error_message=row.error_message,
                )
                for row in rows
            ]

    def resume_pending_workflows(self) -> list[WorkflowSummaryDTO]:
        """Recover active or waiting-approval workflows upon application startup."""
        recovered: list[WorkflowSummaryDTO] = []
        with session_scope(self._session_factory) as session:
            wf_repo = WorkflowRepository(session)
            candidates = wf_repo.list_recoverable()
            for model in candidates:
                wf_repo.append_event(
                    WorkflowEventModel(
                        id=f"wev_{uuid.uuid4().hex[:16]}",
                        project_id=model.project_id,
                        workflow_id=model.id,
                        event_type="workflow.recovered",
                        severity="INFO",
                        payload_json=json.dumps(
                            {
                                "status": model.status,
                                "stage": model.current_stage,
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                recovered.append(self._to_detail(model))

        if recovered:
            logger.info(
                "Recovered durable workflows on startup",
                extra={"context": {"count": len(recovered)}},
            )
            if self._event_bus is not None:
                for wf in recovered:
                    self._event_bus.publish(
                        LiveEvent(
                            project_id=wf.project_id,
                            workflow_id=wf.id,
                            event_type="workflow.recovered",
                            severity=EventSeverity.INFO,
                            payload={
                                "status": wf.status,
                                "stage": wf.current_stage,
                            },
                        )
                    )
        return recovered

    @staticmethod
    def _parse_checkpoint(raw: str, *, workflow_id: str) -> dict[str, Any]:
        try:
            loaded = json.loads(raw)
        except (ValueError, TypeError) as exc:
            logger.warning(
                "Detected corrupt workflow checkpoint JSON; returning recoverable metadata",
                extra={"context": {"workflow_id": workflow_id, "error": str(exc)}},
            )
            return {
                "_corrupt_checkpoint": True,
                "_error": str(exc),
                "_raw_preview": raw[:200],
            }
        if not isinstance(loaded, dict):
            logger.warning(
                "Detected non-object workflow checkpoint JSON",
                extra={"context": {"workflow_id": workflow_id}},
            )
            return {"_corrupt_checkpoint": True, "_error": "Checkpoint root must be a JSON object"}
        return loaded

    @classmethod
    def _to_detail(cls, model: WorkflowModel) -> WorkflowDetailDTO:
        return WorkflowDetailDTO(
            id=model.id,
            project_id=model.project_id,
            workflow_type=model.workflow_type,
            status=model.status,
            current_stage=model.current_stage,
            updated_at=model.updated_at,
            checkpoint=cls._parse_checkpoint(model.checkpoint_json, workflow_id=model.id),
        )

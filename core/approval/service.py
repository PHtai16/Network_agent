"""Human Approval L0-L3 lifecycle service bound to exact device, version, and diff hash."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    NotFoundError,
    ValidationError,
)
from database.models.entities import (
    ApprovalModel,
    ConfigurationVersionModel,
    DeviceModel,
    ProjectModel,
    WorkflowModel,
)
from database.session import session_scope
from security.access_control.permissions import ApprovalLevel
from security.audit.audit_logger import AuditLogService

logger = logging.getLogger(__name__)


class ApprovalStatus(StrEnum):
    """Canonical approval lifecycle statuses matching SQLite check constraint."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"


class ApprovalDecisionAction(StrEnum):
    """Human review actions supported by NEA Approval Center."""

    APPROVE = "approve"
    REJECT = "reject"
    REQUEST_REVISION = "request_revision"


class CreateApprovalRequest(BaseModel):
    """Payload creating a pending L0-L3 approval bound to exact diff hash."""

    workflow_id: str
    device_id: str | None = None
    config_version_id: str | None = None
    approval_level: ApprovalLevel
    diff_hash: str = Field(min_length=4, max_length=64)


class ApprovalRecordDTO(BaseModel):
    """API & UI representation of an approval ticket."""

    id: str
    project_id: str
    workflow_id: str
    device_id: str | None = None
    config_version_id: str | None = None
    approval_level: ApprovalLevel
    diff_hash: str
    status: ApprovalStatus
    approved_by: str | None = None
    approved_at: datetime | None = None
    invalidated_at: datetime | None = None


class ApprovalService:
    """Manages immutable L0-L3 approvals and auto-invalidation on config drift."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit_service
        self._event_bus = event_bus

    def request_approval(
        self,
        project_id: str,
        payload: CreateApprovalRequest,
    ) -> ApprovalRecordDTO:
        """Create a pending human approval bound strictly to workflow, device, version & hash."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            wf = db.get(WorkflowModel, payload.workflow_id)
            if wf is None or wf.project_id != project_id:
                raise NotFoundError(
                    f"Workflow '{payload.workflow_id}' not found in project '{project_id}'"
                )
            if payload.device_id is not None:
                dev = db.get(DeviceModel, payload.device_id)
                if dev is None or dev.project_id != project_id:
                    raise NotFoundError(
                        f"Device '{payload.device_id}' not found in project '{project_id}'"
                    )
            if payload.config_version_id is not None:
                ver = db.get(ConfigurationVersionModel, payload.config_version_id)
                if ver is None:
                    raise NotFoundError(
                        f"Configuration version not found: {payload.config_version_id}"
                    )
                if ver.diff_hash != payload.diff_hash:
                    raise ValidationError(
                        "Approval diff_hash does not match referenced configuration_version"
                    )

            row = ApprovalModel(
                id=str(uuid.uuid4()),
                project_id=project_id,
                workflow_id=payload.workflow_id,
                device_id=payload.device_id,
                config_version_id=payload.config_version_id,
                approval_level=payload.approval_level.value,
                diff_hash=payload.diff_hash,
                status=ApprovalStatus.PENDING.value,
            )
            db.add(row)
            db.flush()
            dto = self._to_dto(row)

        self._publish(
            project_id=project_id,
            workflow_id=dto.workflow_id,
            device_id=dto.device_id,
            event_type="approval.requested",
            severity=EventSeverity.INFO,
            payload={"approval_id": dto.id, "level": dto.approval_level.value},
        )
        return dto

    def decide(
        self,
        *,
        project_id: str,
        approval_id: str,
        action: ApprovalDecisionAction,
        actor: str = "operator",
        expected_diff_hash: str | None = None,
        reason: str = "",
    ) -> ApprovalRecordDTO:
        """Apply human Approve, Reject, or Request Revision decision."""
        with session_scope(self._session_factory) as db:
            row = db.get(ApprovalModel, approval_id)
            if row is None or row.project_id != project_id:
                raise NotFoundError(
                    f"Approval '{approval_id}' not found in project '{project_id}'"
                )
            if row.status == ApprovalStatus.INVALIDATED.value:
                raise ApprovalInvalidatedError(
                    f"Approval '{approval_id}' is already invalidated and must be re-created"
                )
            if row.status != ApprovalStatus.PENDING.value:
                raise ValidationError(
                    f"Approval '{approval_id}' is in status '{row.status}', not pending"
                )

            now = datetime.now(UTC)
            if action == ApprovalDecisionAction.APPROVE:
                if expected_diff_hash is not None and row.diff_hash != expected_diff_hash:
                    row.status = ApprovalStatus.INVALIDATED.value
                    row.invalidated_at = now
                    db.flush()
                    raise ApprovalInvalidatedError(
                        f"Approval '{approval_id}' diff hash changed before signoff"
                    )
                row.status = ApprovalStatus.APPROVED.value
                row.approved_by = actor
                row.approved_at = now
            elif action == ApprovalDecisionAction.REJECT:
                row.status = ApprovalStatus.REJECTED.value
                row.approved_by = actor
            else:
                row.status = ApprovalStatus.INVALIDATED.value
                row.invalidated_at = now
                row.approved_by = actor
            db.flush()
            dto = self._to_dto(row)

        self._audit_record(
            project_id=project_id,
            action=f"approval.{action.value}",
            resource_id=approval_id,
            outcome="success",
            details={
                "status": dto.status.value,
                "level": dto.approval_level.value,
                "reason": reason,
            },
        )
        self._publish(
            project_id=project_id,
            workflow_id=dto.workflow_id,
            device_id=dto.device_id,
            event_type=f"approval.{dto.status.value}",
            severity=EventSeverity.INFO,
            payload={"approval_id": dto.id, "actor": actor},
        )
        return dto

    def verify_for_execution(
        self,
        *,
        approval_id: str,
        device_id: str,
        config_version_id: str,
        diff_hash: str,
    ) -> ApprovalRecordDTO:
        """Strictly validate an approval before any device configuration change executes."""
        with session_scope(self._session_factory) as db:
            row = db.get(ApprovalModel, approval_id)
            if row is None:
                raise ApprovalRequiredError(f"Approval '{approval_id}' not found")
            if row.device_id and row.device_id != device_id:
                raise ValidationError(
                    f"Approval '{approval_id}' is bound to device '{row.device_id}', "
                    f"not '{device_id}'"
                )
            if row.config_version_id and row.config_version_id != config_version_id:
                row.status = ApprovalStatus.INVALIDATED.value
                row.invalidated_at = datetime.now(UTC)
                db.flush()
                raise ApprovalInvalidatedError(
                    f"Approval '{approval_id}' invalidated: config version changed"
                )
            if row.diff_hash != diff_hash:
                row.status = ApprovalStatus.INVALIDATED.value
                row.invalidated_at = datetime.now(UTC)
                db.flush()
                raise ApprovalInvalidatedError(
                    f"Approval '{approval_id}' invalidated: exact diff hash changed"
                )
            if row.status == ApprovalStatus.INVALIDATED.value:
                raise ApprovalInvalidatedError(f"Approval '{approval_id}' has been invalidated")
            if row.status != ApprovalStatus.APPROVED.value:
                raise ApprovalRequiredError(
                    f"Approval '{approval_id}' status is '{row.status}', not 'approved'"
                )
            return self._to_dto(row)

    def list_approvals(self, project_id: str) -> list[ApprovalRecordDTO]:
        """List all approvals scoped to ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(ApprovalModel).where(ApprovalModel.project_id == project_id)
            ).all()
            return [self._to_dto(r) for r in rows]

    @staticmethod
    def _to_dto(row: ApprovalModel) -> ApprovalRecordDTO:
        return ApprovalRecordDTO(
            id=row.id,
            project_id=row.project_id,
            workflow_id=row.workflow_id,
            device_id=row.device_id,
            config_version_id=row.config_version_id,
            approval_level=ApprovalLevel(row.approval_level),
            diff_hash=row.diff_hash,
            status=ApprovalStatus(row.status),
            approved_by=row.approved_by,
            approved_at=row.approved_at,
            invalidated_at=row.invalidated_at,
        )

    def _audit_record(
        self,
        *,
        project_id: str,
        action: str,
        resource_id: str,
        outcome: str,
        details: dict[str, str],
    ) -> None:
        if self._audit is None:
            return
        self._audit.record(
            actor="approval_service",
            action=action,
            resource_type="approval",
            resource_id=resource_id,
            outcome=outcome,
            project_id=project_id,
            details=details,
        )

    def _publish(
        self,
        *,
        project_id: str,
        workflow_id: str,
        device_id: str | None,
        event_type: str,
        severity: EventSeverity,
        payload: dict[str, str],
    ) -> None:
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    workflow_id=workflow_id,
                    device_id=device_id,
                    event_type=event_type,
                    severity=severity,
                    payload=payload,
                )
            )

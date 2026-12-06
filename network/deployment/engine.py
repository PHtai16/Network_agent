"""Policy-gated, dependency-ordered Network Deployment Engine."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.approval.service import ApprovalService
from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    NotFoundError,
    ValidationError,
)
from core.workflow.dependency_graph import DependencyGraph, DependencyTaskNode
from core.workflow.engine import WorkflowService, WorkflowStatus
from database.models.entities import (
    ApprovalModel,
    ConfigurationModel,
    ConfigurationVersionModel,
    DeploymentModel,
    DeploymentStepModel,
    DeviceModel,
    ProjectModel,
    WorkflowModel,
    WorkflowTaskModel,
)
from database.session import session_scope
from drivers.base.registry import DriverRegistry
from network.configuration.service import ConfigurationEngineService
from security.access_control.permissions import (
    ActionCategory,
    ApprovalLevel,
    EnvironmentMode,
    evaluate_action_policy,
)
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor
from transports.base import ConnectionConfig, DeviceTransport
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger(__name__)


_APPROVAL_RANK: dict[ApprovalLevel, int] = {
    ApprovalLevel.L0: 0,
    ApprovalLevel.L1: 1,
    ApprovalLevel.L2: 2,
    ApprovalLevel.L3: 3,
}


class DeploymentDevicePlanItem(BaseModel):
    """Single approved device target inside a multi-device deployment batch."""

    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_id: str
    config_version_id: str
    approval_id: str | None = None
    action_category: ActionCategory = ActionCategory.LOCAL_CONFIG_CHANGE
    depends_on_task_ids: list[str] = Field(default_factory=list)
    idempotency_key: str
    connection_config: ConnectionConfig


class DeploymentExecutionRequest(BaseModel):
    """Validated deployment batch plan executed in topological dependency order."""

    project_id: str
    workflow_id: str
    primary_approval_id: str
    environment_mode: EnvironmentMode = EnvironmentMode.LAB
    items: list[DeploymentDevicePlanItem] = Field(min_length=1)


class DeploymentStepDTO(BaseModel):
    """Per-device execution result recorded inside DeploymentResultDTO."""

    id: str
    device_id: str
    sequence_order: int
    status: str
    result_summary: str


class DeploymentResultDTO(BaseModel):
    """Summary of a completed, partial, or blocked network deployment run."""

    id: str
    project_id: str
    workflow_id: str
    approval_id: str
    status: str
    steps: list[DeploymentStepDTO] = Field(default_factory=list)
    started_at: datetime | None = None
    completed_at: datetime | None = None


TransportFactory = Callable[[ConnectionConfig], DeviceTransport]


class DeploymentEngine:
    """Executes ONLY approved ConfigurationVersions with backups, DAG order & idempotency."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        approval_service: ApprovalService,
        config_engine: ConfigurationEngineService,
        driver_registry: DriverRegistry,
        session_manager: ConnectionSessionManager,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
        workflow_service: WorkflowService | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._approvals = approval_service
        self._config_engine = config_engine
        self._drivers = driver_registry
        self._sessions = session_manager
        self._audit = audit_service
        self._event_bus = event_bus
        self._workflows = workflow_service
        self._redactor = redactor

    def _sanitize(self, text: str) -> str:
        """Scrub sensitive tokens from error summaries and logs."""
        if self._redactor is None:
            return text
        return self._redactor.redact_text(text)

    def reject_unapproved_raw_commands(
        self,
        *,
        device_id: str,
        commands: list[str],
    ) -> None:
        """Explicit guardrail blocking raw/LLM self-generated commands bypassing ConfigVersion."""
        del device_id, commands
        raise ApprovalRequiredError(
            "Direct unapproved raw configuration commands are forbidden. "
            "Render a versioned ConfigurationVersion and obtain L1-L3 Approval first."
        )

    def execute_deployment(
        self,
        request: DeploymentExecutionRequest,
        *,
        transport_factory: TransportFactory | None = None,
    ) -> DeploymentResultDTO:
        """Execute an approved multi-device deployment batch in DAG dependency order."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, request.project_id) is None:
                raise NotFoundError(f"Project not found: {request.project_id}")
            wf = db.get(WorkflowModel, request.workflow_id)
            if wf is None or wf.project_id != request.project_id:
                raise NotFoundError(
                    f"Workflow '{request.workflow_id}' not found in project '{request.project_id}'"
                )
            primary_app = db.get(ApprovalModel, request.primary_approval_id)
            if (
                primary_app is None
                or primary_app.project_id != request.project_id
                or primary_app.workflow_id != request.workflow_id
            ):
                raise ApprovalRequiredError(
                    f"Primary approval '{request.primary_approval_id}' not found for workflow"
                )
            if primary_app.status == "invalidated":
                raise ApprovalInvalidatedError(
                    f"Primary approval '{request.primary_approval_id}' has been invalidated"
                )
            if primary_app.status != "approved":
                raise ApprovalRequiredError(
                    f"Primary approval '{request.primary_approval_id}' status is "
                    f"'{primary_app.status}', not 'approved'"
                )

        seen_keys: set[str] = set()
        for item in request.items:
            if item.idempotency_key in seen_keys:
                raise ValidationError(
                    f"Duplicate idempotency_key in deployment request: '{item.idempotency_key}'"
                )
            seen_keys.add(item.idempotency_key)

        # Validate Policy & Approval BEFORE creating deployment or connecting to devices
        items_by_task = {item.task_id: item for item in request.items}
        dag = DependencyGraph(
            [
                DependencyTaskNode(
                    task_id=item.task_id,
                    device_id=item.device_id,
                    name=f"Deploy {item.device_id}",
                    depends_on=item.depends_on_task_ids,
                    idempotency_key=item.idempotency_key,
                )
                for item in request.items
            ]
        )

        # Pre-verify Policy + Approval binding for every item in plan
        loaded_configs: dict[str, tuple[str, str, str]] = {}
        for item in request.items:
            approval_id = item.approval_id or request.primary_approval_id
            with session_scope(self._session_factory) as db:
                ver = db.get(ConfigurationVersionModel, item.config_version_id)
                dev = db.get(DeviceModel, item.device_id)
                if ver is None:
                    raise NotFoundError(
                        f"ConfigurationVersion not found: {item.config_version_id}"
                    )
                cfg = db.get(ConfigurationModel, ver.configuration_id)
                if cfg is None or cfg.project_id != request.project_id:
                    raise NotFoundError(
                        f"ConfigurationVersion '{item.config_version_id}' "
                        f"not found in project '{request.project_id}'"
                    )
                if cfg.device_id != item.device_id:
                    raise ValidationError(
                        f"ConfigurationVersion '{item.config_version_id}' belongs to "
                        f"device '{cfg.device_id}', not '{item.device_id}'"
                    )
                if not ver.preflight_passed:
                    raise ValidationError(
                        f"ConfigurationVersion '{item.config_version_id}' "
                        "failed preflight checks"
                    )
                if dev is None or dev.project_id != request.project_id:
                    raise NotFoundError(
                        f"Device '{item.device_id}' not found in project '{request.project_id}'"
                    )
                diff_hash = ver.diff_hash
                rendered_text = ver.rendered_config
                vendor = dev.vendor.strip().lower()

            approval_dto = self._approvals.verify_for_execution(
                approval_id=approval_id,
                device_id=item.device_id,
                config_version_id=item.config_version_id,
                diff_hash=diff_hash,
                project_id=request.project_id,
                workflow_id=request.workflow_id,
            )
            policy_decision = evaluate_action_policy(
                category=item.action_category,
                environment=request.environment_mode,
                has_project_scope=True,
            )
            if not policy_decision.allowed:
                raise ApprovalRequiredError(policy_decision.reason)
            if (
                _APPROVAL_RANK[approval_dto.approval_level]
                < _APPROVAL_RANK[policy_decision.required_level]
            ):
                raise ApprovalRequiredError(
                    f"Action '{item.action_category.value}' requires "
                    f"{policy_decision.required_level.value} approval, "
                    f"got {approval_dto.approval_level.value}"
                )
            loaded_configs[item.task_id] = (vendor, rendered_text, approval_id)

        deployment_id = str(uuid.uuid4())
        started_at = datetime.now(UTC)
        with session_scope(self._session_factory) as db:
            db.add(
                DeploymentModel(
                    id=deployment_id,
                    project_id=request.project_id,
                    workflow_id=request.workflow_id,
                    approval_id=request.primary_approval_id,
                    status="RUNNING",
                    started_at=started_at,
                )
            )
            db.flush()

        dag.persist_tasks(self._session_factory, workflow_id=request.workflow_id)
        step_dtos: list[DeploymentStepDTO] = []
        any_failed = False

        for order_idx, node in enumerate(dag.topological_order(), start=1):
            current_node = dag.get_task(node.task_id)
            if current_node.status.value == "BLOCKED":
                step_dtos.append(
                    self._save_step(
                        deployment_id=deployment_id,
                        device_id=items_by_task[node.task_id].device_id,
                        sequence_order=order_idx,
                        status="BLOCKED",
                        summary=current_node.error_message or "Blocked by upstream failure",
                    )
                )
                continue

            item = items_by_task[node.task_id]
            # Idempotency guard: if this exact key already completed, skip re-applying!
            if self._is_idempotency_completed(item.idempotency_key):
                dag.mark_completed(node.task_id)
                step_dtos.append(
                    self._save_step(
                        deployment_id=deployment_id,
                        device_id=item.device_id,
                        sequence_order=order_idx,
                        status="SKIPPED_IDEMPOTENT",
                        summary=f"Skipped duplicate idempotency_key={item.idempotency_key}",
                    )
                )
                continue

            dag.mark_running(node.task_id)
            dag.persist_tasks(self._session_factory, workflow_id=request.workflow_id)

            vendor, rendered_text, approval_id = loaded_configs[node.task_id]
            driver = self._drivers.get_driver(vendor, session_manager=self._sessions)
            transport = transport_factory(item.connection_config) if transport_factory else None
            session_id: str | None = None
            try:
                sess = driver.connect(
                    device_id=item.device_id,
                    project_id=request.project_id,
                    config=item.connection_config,
                    transport=transport,
                )
                session_id = sess.session_id
                pre_backup = driver.backup_config(session_id)
                self._config_engine.store_backup(
                    project_id=request.project_id,
                    device_id=item.device_id,
                    content=pre_backup.content,
                    backup_kind="pre_change",
                )
                lines = [ln for ln in rendered_text.splitlines() if ln.strip()]
                driver.apply_config(session_id, lines, approval_token_id=approval_id)
                dag.mark_completed(node.task_id)
                dag.persist_tasks(self._session_factory, workflow_id=request.workflow_id)
                step_dtos.append(
                    self._save_step(
                        deployment_id=deployment_id,
                        device_id=item.device_id,
                        sequence_order=order_idx,
                        status="COMPLETED",
                        summary=f"Applied {len(lines)} lines cleanly with pre-change backup",
                    )
                )
                self._emit_event(
                    project_id=request.project_id,
                    workflow_id=request.workflow_id,
                    task_id=node.task_id,
                    device_id=item.device_id,
                    event_type="deployment.step_completed",
                    severity=EventSeverity.INFO,
                    payload={"sequence": order_idx, "lines_applied": len(lines)},
                )
            except Exception as exc:
                any_failed = True
                safe_err = self._sanitize(str(exc))
                dag.mark_failed(node.task_id, safe_err)
                dag.persist_tasks(self._session_factory, workflow_id=request.workflow_id)
                step_dtos.append(
                    self._save_step(
                        deployment_id=deployment_id,
                        device_id=item.device_id,
                        sequence_order=order_idx,
                        status="FAILED",
                        summary=f"Deployment error: {safe_err}",
                    )
                )
                self._emit_event(
                    project_id=request.project_id,
                    workflow_id=request.workflow_id,
                    task_id=node.task_id,
                    device_id=item.device_id,
                    event_type="deployment.step_failed",
                    severity=EventSeverity.ERROR,
                    payload={"error": safe_err},
                )
            finally:
                if session_id is not None:
                    try:
                        driver.disconnect(session_id)
                    except Exception as disc_exc:
                        logger.warning(
                            "Failed disconnecting session %s for device %s: %s",
                            session_id,
                            item.device_id,
                            self._sanitize(str(disc_exc)),
                        )

        dag.persist_tasks(self._session_factory, workflow_id=request.workflow_id)
        final_status = "FAILED" if any_failed else "COMPLETED"
        completed_at = datetime.now(UTC)
        with session_scope(self._session_factory) as db:
            dep_row = db.get(DeploymentModel, deployment_id)
            if dep_row is not None:
                dep_row.status = final_status
                dep_row.completed_at = completed_at

        if self._audit is not None:
            self._audit.record(
                actor="deployment_engine",
                action="deployment.finished",
                resource_type="deployment",
                resource_id=deployment_id,
                outcome="success" if not any_failed else "failure",
                project_id=request.project_id,
                details={"status": final_status, "step_count": str(len(step_dtos))},
            )
        return DeploymentResultDTO(
            id=deployment_id,
            project_id=request.project_id,
            workflow_id=request.workflow_id,
            approval_id=request.primary_approval_id,
            status=final_status,
            steps=step_dtos,
            started_at=started_at,
            completed_at=completed_at,
        )

    def recover_interrupted_deployments(self) -> list[DeploymentResultDTO]:
        """Mark interrupted mid-write deployments on startup and block unfinished tasks."""
        affected: list[tuple[str, str, str]] = []
        results: list[DeploymentResultDTO] = []
        now = datetime.now(UTC)

        with session_scope(self._session_factory) as db:
            running_deps = db.scalars(
                select(DeploymentModel).where(DeploymentModel.status == "RUNNING")
            ).all()
            for dep in running_deps:
                dep.status = "INTERRUPTED"
                dep.completed_at = now
                running_tasks = db.scalars(
                    select(WorkflowTaskModel).where(
                        WorkflowTaskModel.workflow_id == dep.workflow_id,
                        WorkflowTaskModel.status == WorkflowStatus.RUNNING.value,
                    )
                ).all()
                for task in running_tasks:
                    task.status = WorkflowStatus.BLOCKED.value
                    task.error_message = (
                        "Interrupted mid-deployment on restart; "
                        "verify device state before resuming"
                    )
                steps = db.scalars(
                    select(DeploymentStepModel)
                    .where(DeploymentStepModel.deployment_id == dep.id)
                    .order_by(DeploymentStepModel.sequence_order.asc())
                ).all()
                affected.append((dep.project_id, dep.workflow_id, dep.id))
                results.append(
                    DeploymentResultDTO(
                        id=dep.id,
                        project_id=dep.project_id,
                        workflow_id=dep.workflow_id,
                        approval_id=dep.approval_id,
                        status=dep.status,
                        started_at=dep.started_at,
                        completed_at=dep.completed_at,
                        steps=[
                            DeploymentStepDTO(
                                id=s.id,
                                device_id=s.device_id,
                                sequence_order=s.sequence_order,
                                status=s.status,
                                result_summary=s.result_summary,
                            )
                            for s in steps
                        ],
                    )
                )

        seen_workflows: set[str] = set()
        for project_id, workflow_id, dep_id in affected:
            if self._workflows is not None and workflow_id not in seen_workflows:
                seen_workflows.add(workflow_id)
                wf_detail = self._workflows.get_workflow(workflow_id)
                if wf_detail.status == WorkflowStatus.RUNNING.value:
                    self._workflows.transition_workflow(
                        workflow_id=workflow_id,
                        target_status=WorkflowStatus.BLOCKED,
                        actor="system_recovery",
                        reason=(
                            "Deployment interrupted prior to restart; "
                            "verify device state before resuming"
                        ),
                    )
            if self._audit is not None:
                self._audit.record(
                    actor="deployment_engine",
                    action="deployment.interrupted_recovered",
                    resource_type="deployment",
                    resource_id=dep_id,
                    outcome="warning",
                    project_id=project_id,
                    details={"workflow_id": workflow_id, "status": "INTERRUPTED"},
                )
            if self._event_bus is not None:
                self._event_bus.publish(
                    LiveEvent(
                        project_id=project_id,
                        workflow_id=workflow_id,
                        event_type="deployment.interrupted_recovered",
                        severity=EventSeverity.WARNING,
                        payload={"deployment_id": dep_id, "status": "INTERRUPTED"},
                    )
                )
        return results

    def list_deployments(self, project_id: str) -> list[DeploymentResultDTO]:
        """List all deployments and their ordered steps for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(DeploymentModel).where(DeploymentModel.project_id == project_id)
            ).all()
            results: list[DeploymentResultDTO] = []
            for row in rows:
                steps = db.scalars(
                    select(DeploymentStepModel)
                    .where(DeploymentStepModel.deployment_id == row.id)
                    .order_by(DeploymentStepModel.sequence_order.asc())
                ).all()
                results.append(
                    DeploymentResultDTO(
                        id=row.id,
                        project_id=row.project_id,
                        workflow_id=row.workflow_id,
                        approval_id=row.approval_id,
                        status=row.status,
                        started_at=row.started_at,
                        completed_at=row.completed_at,
                        steps=[
                            DeploymentStepDTO(
                                id=s.id,
                                device_id=s.device_id,
                                sequence_order=s.sequence_order,
                                status=s.status,
                                result_summary=s.result_summary,
                            )
                            for s in steps
                        ],
                    )
                )
            return results

    def _is_idempotency_completed(self, idempotency_key: str) -> bool:
        with session_scope(self._session_factory) as db:
            existing = db.scalar(
                select(WorkflowTaskModel).where(
                    WorkflowTaskModel.idempotency_key == idempotency_key
                )
            )
            return existing is not None and existing.status == "COMPLETED"

    def _save_step(
        self,
        *,
        deployment_id: str,
        device_id: str,
        sequence_order: int,
        status: str,
        summary: str,
    ) -> DeploymentStepDTO:
        step_id = str(uuid.uuid4())
        with session_scope(self._session_factory) as db:
            row = DeploymentStepModel(
                id=step_id,
                deployment_id=deployment_id,
                device_id=device_id,
                sequence_order=sequence_order,
                status=status,
                result_summary=summary,
            )
            db.add(row)
            db.flush()
            return DeploymentStepDTO(
                id=row.id,
                device_id=row.device_id,
                sequence_order=row.sequence_order,
                status=row.status,
                result_summary=row.result_summary,
            )

    def _emit_event(
        self,
        *,
        project_id: str,
        workflow_id: str,
        task_id: str,
        device_id: str,
        event_type: str,
        severity: EventSeverity,
        payload: dict[str, object],
    ) -> None:
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    workflow_id=workflow_id,
                    task_id=task_id,
                    device_id=device_id,
                    event_type=event_type,
                    severity=severity,
                    payload=payload,
                )
            )

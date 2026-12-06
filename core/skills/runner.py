"""Skill Runner orchestrating manifest-validated 10-stage and 12-stage Core Workflows."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalRequiredError,
    AuthorizationError,
    NotFoundError,
    ValidationError,
)
from core.skills.manifest import ApprovalGateSpec, SkillManifest
from core.skills.registry import SkillRegistry
from core.workflow.engine import WorkflowService, WorkflowStatus
from database.models.entities import ApprovalModel, ProjectModel, SkillRunModel, WorkflowModel
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

INCIDENT_INVESTIGATION_STAGES: tuple[str, ...] = (
    "Intake",
    "Discovery",
    "Evidence Collection",
    "Hypothesis Generation",
    "Adaptive Investigation",
    "Root Cause Analysis",
    "Remediation Proposal",
    "Human Approval",
    "Remediation",
    "Verification",
)

NETWORK_DEPLOYMENT_STAGES: tuple[str, ...] = (
    "Project Import",
    "Network Design",
    "Configuration Preparation",
    "Site Discovery",
    "Reconciliation",
    "Deployment Planning",
    "Preflight & Backup",
    "Human Approval",
    "Staged Deployment",
    "Validation",
    "Documentation",
    "Handover",
)


class SkillRunDTO(BaseModel):
    """Persistent Skill Runner execution record linked to a Workflow."""

    id: str
    project_id: str
    skill_id: str
    skill_version: str
    workflow_id: str
    status: str
    current_stage: str
    total_stages: int
    completed_stages: list[str] = Field(default_factory=list)
    inputs: dict[str, Any] = Field(default_factory=dict)
    outputs: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime
    completed_at: datetime | None = None


class SkillRunner:
    """Executes Core Skills strictly via Skill Manifest permissions and durable Workflows."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        skill_registry: SkillRegistry,
        workflow_service: WorkflowService,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._registry = skill_registry
        self._workflows = workflow_service
        self._audit = audit_service
        self._event_bus = event_bus
        self._redactor = redactor

    def get_stages_for_skill(self, skill_id: str) -> tuple[str, ...]:
        """Return canonical ordered workflow stages defined for a registered Skill."""
        if skill_id == "incident-investigation":
            return INCIDENT_INVESTIGATION_STAGES
        if skill_id == "network-deployment":
            return NETWORK_DEPLOYMENT_STAGES
        return ("Initialize", "Analyze", "Execute", "Verify", "Complete")

    def check_tool_allowed(self, skill_id: str, tool_name: str) -> None:
        """Enforce manifest ``allowed_tools`` boundary for a Skill execution."""
        manifest = self._registry.get(skill_id)
        for allowed in manifest.allowed_tools:
            if tool_name == allowed:
                return
            if "." not in allowed and tool_name.startswith(f"{allowed}."):
                return
        raise AuthorizationError(
            f"Skill '{skill_id}' is not permitted to invoke tool '{tool_name}'"
        )

    def check_vendor_supported(self, skill_id: str, vendor: str) -> str:
        """Validate target vendor against the Skill's ``supported_device_matrix``."""
        manifest = self._registry.get(skill_id)
        normalized = vendor.strip().lower()
        wave_1 = {v.strip().lower() for v in manifest.supported_device_matrix.wave_1}
        wave_2 = {v.strip().lower() for v in manifest.supported_device_matrix.wave_2}
        if normalized in wave_1:
            return "wave_1"
        if normalized in wave_2:
            raise ValidationError(
                f"Vendor '{normalized}' is declared in Wave 2 for skill '{skill_id}' "
                "and is not yet implemented"
            )
        raise ValidationError(
            f"Vendor '{normalized}' is not supported by skill '{skill_id}'"
        )

    def get_stage_approval_gates(
        self, skill_id: str, stage_name: str
    ) -> list[ApprovalGateSpec]:
        """Return approval gates declared in the manifest matching ``stage_name``."""
        manifest = self._registry.get(skill_id)
        matched: list[ApprovalGateSpec] = []
        for gate in manifest.approval_gates:
            if gate.stage == stage_name:
                matched.append(gate)
            elif (
                skill_id == "incident-investigation"
                and stage_name in {"Human Approval", "Remediation"}
                and gate.gate_id == "remediation_approval"
            ):
                matched.append(gate)
        return matched

    def match_skills_by_intent(self, intent: str) -> list[SkillManifest]:
        """Return registered Skill manifests matching a trigger intent."""
        normalized = intent.strip().lower()
        return [
            manifest
            for manifest in self._registry.list_all()
            if normalized in {i.lower() for i in manifest.trigger_conditions.intents}
        ]

    def start_skill_run(
        self,
        *,
        project_id: str,
        skill_id: str,
        inputs: dict[str, Any],
    ) -> SkillRunDTO:
        """Validate manifest & required inputs, then initialize SkillRun + linked Workflow."""
        manifest = self._registry.get(skill_id)
        for req_key in manifest.required_inputs:
            if req_key == "project_id":
                continue
            if req_key not in inputs or inputs[req_key] in (None, "", []):
                raise ValidationError(
                    f"Skill '{skill_id}' missing required input '{req_key}'"
                )

        stages = self.get_stages_for_skill(skill_id)
        safe_inputs = (
            self._redactor.redact_mapping({"project_id": project_id, **inputs})
            if self._redactor is not None
            else {"project_id": project_id, **inputs}
        )
        run_id = str(uuid.uuid4())
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            db.add(
                SkillRunModel(
                    id=run_id,
                    project_id=project_id,
                    skill_id=manifest.id,
                    skill_version=manifest.version,
                    status=WorkflowStatus.RUNNING.value,
                    inputs_json=json.dumps(safe_inputs),
                    outputs_json=json.dumps({"completed_stages": [], "outputs": {}}),
                )
            )
            db.flush()

        wf_dto = self._workflows.create_workflow(
            project_id=project_id,
            workflow_type=manifest.id,
            current_stage=stages[0],
            checkpoint={
                "skill_run_id": run_id,
                "permission_mode": manifest.permission_level.default_mode,
                "completed_stages": [],
            },
        )
        with session_scope(self._session_factory) as db:
            wf_row = db.get(WorkflowModel, wf_dto.id)
            if wf_row is not None:
                wf_row.skill_run_id = run_id
        self._workflows.transition_workflow(
            workflow_id=wf_dto.id,
            target_status=WorkflowStatus.RUNNING,
            current_stage=stages[0],
            reason=f"Started Skill '{manifest.id}' v{manifest.version}",
        )

        if self._audit is not None:
            self._audit.record(
                actor="skill_runner",
                action="skill_run.started",
                resource_type="skill_run",
                resource_id=run_id,
                outcome="success",
                project_id=project_id,
                details={"skill_id": manifest.id, "workflow_id": wf_dto.id},
            )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    workflow_id=wf_dto.id,
                    event_type="skill_run.started",
                    severity=EventSeverity.INFO,
                    payload={"skill_run_id": run_id, "skill_id": manifest.id, "stage": stages[0]},
                )
            )
        return self.get_run(run_id)

    def advance_stage(
        self,
        *,
        skill_run_id: str,
        stage_name: str,
        stage_outputs: dict[str, Any] | None = None,
        workflow_status: WorkflowStatus = WorkflowStatus.RUNNING,
    ) -> SkillRunDTO:
        """Record stage completion inside both SkillRun outputs and Workflow checkpoint."""
        with session_scope(self._session_factory) as db:
            run_row = db.get(SkillRunModel, skill_run_id)
            if run_row is None:
                raise NotFoundError(f"SkillRun not found: {skill_run_id}")
            wf_row = db.scalar(
                select(WorkflowModel).where(WorkflowModel.skill_run_id == skill_run_id)
            )
            if wf_row is None:
                raise NotFoundError(f"Linked Workflow missing for SkillRun: {skill_run_id}")
            skill_id = run_row.skill_id
            valid_stages = self.get_stages_for_skill(skill_id)
            if stage_name not in valid_stages:
                raise ValidationError(
                    f"Unknown stage '{stage_name}' for skill '{skill_id}'. "
                    f"Valid stages: {list(valid_stages)}"
                )
            workflow_id = wf_row.id
            project_id = run_row.project_id
            payload = json.loads(run_row.outputs_json)
            completed: list[str] = list(payload.get("completed_stages", []))
            if stage_name not in completed:
                completed.append(stage_name)
            outputs_map: dict[str, Any] = dict(payload.get("outputs", {}))
            if stage_outputs:
                clean_outputs = (
                    self._redactor.redact_mapping(stage_outputs)
                    if self._redactor is not None
                    else stage_outputs
                )
                outputs_map[stage_name] = clean_outputs

            requires_execution_approval = workflow_status == WorkflowStatus.RUNNING and (
                (skill_id == "incident-investigation" and stage_name == "Remediation")
                or (skill_id == "network-deployment" and stage_name == "Staged Deployment")
            )
            if requires_execution_approval:
                approved_ticket = db.scalar(
                    select(ApprovalModel).where(
                        ApprovalModel.workflow_id == workflow_id,
                        ApprovalModel.status == "approved",
                        ApprovalModel.approval_level.in_(("L2", "L3")),
                    )
                )
                if approved_ticket is None:
                    raise ApprovalRequiredError(
                        f"Stage '{stage_name}' for skill '{skill_id}' requires an approved "
                        "L2 or L3 approval ticket"
                    )

        current_wf = self._workflows.get_workflow(workflow_id)
        if current_wf.status != workflow_status:
            self._workflows.transition_workflow(
                workflow_id=workflow_id,
                target_status=workflow_status,
                current_stage=stage_name,
                checkpoint_patch={"completed_stages": completed},
                reason=f"Skill stage '{stage_name}' -> {workflow_status.value}",
            )
        else:
            with session_scope(self._session_factory) as db:
                wf = db.get(WorkflowModel, workflow_id)
                if wf is not None:
                    wf.current_stage = stage_name
                    cp = json.loads(wf.checkpoint_json)
                    cp["completed_stages"] = completed
                    wf.checkpoint_json = json.dumps(cp)

        with session_scope(self._session_factory) as db:
            run_row = db.get(SkillRunModel, skill_run_id)
            if run_row is not None:
                run_row.outputs_json = json.dumps(
                    {"completed_stages": completed, "outputs": outputs_map}
                )
                run_row.status = workflow_status.value
                if workflow_status in {
                    WorkflowStatus.COMPLETED,
                    WorkflowStatus.FAILED,
                    WorkflowStatus.CANCELLED,
                }:
                    run_row.completed_at = datetime.now(UTC)

        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    workflow_id=workflow_id,
                    event_type="skill_run.stage_updated",
                    severity=EventSeverity.INFO,
                    payload={
                        "skill_run_id": skill_run_id,
                        "stage": stage_name,
                        "status": workflow_status.value,
                    },
                )
            )
        return self.get_run(skill_run_id)

    def get_run(self, skill_run_id: str) -> SkillRunDTO:
        """Retrieve SkillRunDTO by ID."""
        with session_scope(self._session_factory) as db:
            run_row = db.get(SkillRunModel, skill_run_id)
            if run_row is None:
                raise NotFoundError(f"SkillRun not found: {skill_run_id}")
            wf_row = db.scalar(
                select(WorkflowModel).where(WorkflowModel.skill_run_id == skill_run_id)
            )
            return self._to_dto(run_row, wf_row)

    def list_runs(self, project_id: str) -> list[SkillRunDTO]:
        """List all SkillRun entries for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            runs = db.scalars(
                select(SkillRunModel)
                .where(SkillRunModel.project_id == project_id)
                .order_by(SkillRunModel.started_at.desc())
            ).all()
            result: list[SkillRunDTO] = []
            for run in runs:
                wf_row = db.scalar(
                    select(WorkflowModel).where(WorkflowModel.skill_run_id == run.id)
                )
                result.append(self._to_dto(run, wf_row))
            return result

    def _to_dto(self, run: SkillRunModel, wf: WorkflowModel | None) -> SkillRunDTO:
        out_parsed = json.loads(run.outputs_json)
        stages = self.get_stages_for_skill(run.skill_id)
        return SkillRunDTO(
            id=run.id,
            project_id=run.project_id,
            skill_id=run.skill_id,
            skill_version=run.skill_version,
            workflow_id=wf.id if wf else "",
            status=wf.status if wf else run.status,
            current_stage=wf.current_stage if wf else stages[0],
            total_stages=len(stages),
            completed_stages=list(out_parsed.get("completed_stages", [])),
            inputs=json.loads(run.inputs_json),
            outputs=dict(out_parsed.get("outputs", {})),
            started_at=run.started_at,
            completed_at=run.completed_at,
        )

"""Pydantic v2 HTTP schemas for NEA REST API v1."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from core.workflow import WorkflowStatus


class HealthResponse(BaseModel):
    """Health check projection reporting runtime status and recovered workflows."""

    status: str
    environment: str
    database_ready: bool
    registered_skills: int
    recovered_workflows: int


class CreateWorkflowRequest(BaseModel):
    """Request payload to start a durable workflow inside a project."""

    workflow_type: str = Field(min_length=2, max_length=128)
    current_stage: str = Field(default="initialized", min_length=1, max_length=128)
    checkpoint: dict[str, Any] = Field(default_factory=dict)


class TransitionWorkflowRequest(BaseModel):
    """Request payload to transition an existing workflow state."""

    target_status: WorkflowStatus
    current_stage: str | None = Field(default=None, max_length=128)
    checkpoint_patch: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=500)


class ImportProjectRequest(BaseModel):
    """Request payload to import a previously exported NEA project bundle."""

    bundle: dict[str, Any]
    name_override: str | None = Field(default=None, max_length=200)


class SkillSummaryResponse(BaseModel):
    """Summary of a registered Skill Manifest exposed to GUI and API clients."""

    id: str
    version: str
    name: str
    display_name: str
    category: str
    default_mode: str
    allow_configuration_changes: bool
    max_approval_tier: str
    workflow_definition: str
    wave_1_vendors: list[str]
    wave_2_vendors: list[str]


class AuditRecordResponse(BaseModel):
    """Safe audit entry returned by the REST API."""

    id: str
    project_id: str | None = None
    correlation_id: str
    actor: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    details: dict[str, Any]
    created_at: datetime


class DeviceRegistrationBody(BaseModel):
    """HTTP payload for adding or updating a device in project inventory."""

    hostname: str = Field(min_length=1, max_length=255)
    vendor: str = Field(default="unknown", max_length=64)
    model: str = Field(default="unknown", max_length=128)
    os_version: str = Field(default="unknown", max_length=128)
    management_ip: str | None = Field(default=None, max_length=64)
    role: str = Field(default="unknown", max_length=64)
    discovery_state: str = Field(default="Discovered")


class ImportRequirementBody(BaseModel):
    """HTTP payload for importing a plain-text or base64-encoded project file."""

    filename: str = Field(min_length=3, max_length=255)
    content_text: str | None = None
    content_base64: str | None = None


class TopologyNodePositionBody(BaseModel):
    """HTTP payload for persisting Topology node positions from GUI."""

    pos_x: float
    pos_y: float


class ResolveDriftBody(BaseModel):
    """HTTP payload for resolving or blocking a reconciliation drift item."""

    resolution_status: str = Field(pattern="^(open|accepted_update|blocked)$")


class ApprovalDecisionBody(BaseModel):
    """HTTP payload to approve, reject, or request revision on an approval ticket."""

    action: str = Field(pattern="^(approve|reject|request_revision)$")
    actor: str = Field(default="operator", min_length=1, max_length=128)
    expected_diff_hash: str | None = None
    reason: str = Field(default="", max_length=500)


class StartSkillRunBody(BaseModel):
    """HTTP payload launching a Core Skill run inside a Project."""

    inputs: dict[str, Any] = Field(default_factory=dict)


class AdvanceSkillStageBody(BaseModel):
    """HTTP payload advancing a SkillRun to a validated stage."""

    stage_name: str = Field(min_length=1, max_length=128)
    stage_outputs: dict[str, Any] = Field(default_factory=dict)
    workflow_status: WorkflowStatus = WorkflowStatus.RUNNING


class ExportDocumentationBody(BaseModel):
    """HTTP payload requesting handover documentation export in one of 7 formats."""

    format: str = Field(pattern="^(docx|pdf|xlsx|csv|svg|png|json)$")

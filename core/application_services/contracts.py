"""Application Service Protocol contracts and DTOs enforcing a single source of logic."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field


class CreateProjectRequest(BaseModel):
    """Input DTO for creating an isolated Network Project."""

    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=2000)
    environment: Literal["lab", "production"] = "lab"


class ProjectSummaryDTO(BaseModel):
    """Output DTO summarizing a Network Project."""

    id: str
    name: str
    description: str
    environment: Literal["lab", "production"]
    status: Literal["active", "archived"]
    created_at: datetime
    updated_at: datetime


class RunSkillRequest(BaseModel):
    """Input DTO to invoke a registered NEA Skill through Skill Runner."""

    project_id: str = Field(min_length=1, max_length=64)
    skill_id: str = Field(min_length=1, max_length=128)
    inputs: dict[str, Any] = Field(default_factory=dict)


class SkillRunSummaryDTO(BaseModel):
    """Output DTO tracking a Skill execution."""

    run_id: str
    project_id: str
    skill_id: str
    skill_version: str
    status: str
    workflow_id: str | None = None


class WorkflowSummaryDTO(BaseModel):
    """Output DTO representing a persistent workflow state."""

    id: str
    project_id: str
    workflow_type: str
    status: str
    current_stage: str
    updated_at: datetime


class ApprovalDecisionRequest(BaseModel):
    """Input DTO for human approval or rejection decisions."""

    approval_id: str = Field(min_length=1, max_length=64)
    decision: Literal["approved", "rejected", "revision_requested"]
    reviewer: str = Field(min_length=1, max_length=128)
    diff_hash: str = Field(min_length=8, max_length=64)
    comment: str = Field(default="", max_length=1000)


class ProjectServiceProtocol(Protocol):
    """Contract for Layer 3 Network Project lifecycle operations."""

    def create_project(self, request: CreateProjectRequest) -> ProjectSummaryDTO:
        """Create and persist a new Network Project."""

    def get_project(self, project_id: str) -> ProjectSummaryDTO:
        """Fetch an existing Network Project by ID."""

    def list_projects(self, *, include_archived: bool = False) -> list[ProjectSummaryDTO]:
        """List projects visible in the local workspace."""


class SkillServiceProtocol(Protocol):
    """Contract for listing and running validated NEA Skills."""

    def list_skills(self) -> list[str]:
        """Return registered Skill identifiers."""

    def start_skill(self, request: RunSkillRequest) -> SkillRunSummaryDTO:
        """Validate inputs/preconditions and launch a Skill workflow."""


class WorkflowServiceProtocol(Protocol):
    """Contract for inspecting, pausing, and resuming persistent workflows."""

    def get_workflow(self, workflow_id: str) -> WorkflowSummaryDTO:
        """Return current durable workflow state."""

    def list_project_workflows(self, project_id: str) -> list[WorkflowSummaryDTO]:
        """List workflows bound to a project."""

    def resume_pending_workflows(self) -> list[WorkflowSummaryDTO]:
        """Recover active or waiting workflows after application restart."""


class ApprovalServiceProtocol(Protocol):
    """Contract for Human Approval L0-L3 queue operations."""

    def submit_decision(self, request: ApprovalDecisionRequest) -> dict[str, Any]:
        """Record a human decision bound tightly to exact diff_hash."""


class DiscoveryServiceProtocol(Protocol):
    """Contract for read-only multi-hop device discovery within project scope."""

    def list_project_devices(self, project_id: str) -> list[dict[str, Any]]:
        """List discovered, reachable, and authenticated devices for a project."""


class AuditServiceProtocol(Protocol):
    """Contract for immutable redacted audit trail queries."""

    def list_project_audit_events(
        self, project_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return immutable audit records for a project."""

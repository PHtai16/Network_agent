"""Bounded, secret-redacted Project Context Manager for Native AI & MCP tools."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from core.application_services.project_service import ProjectService
from core.approval.service import ApprovalService
from core.workflow.engine import WorkflowService
from documentation.service import DocumentationService
from network.configuration.service import ConfigurationEngineService
from network.inventory.service import InventoryService
from network.reconciliation.engine import ReconciliationEngine
from network.requirements.service import RequirementService
from network.topology.service import TopologyService
from network.validation.engine import ValidationEngineService
from security.redaction.redactor import SecretRedactor


class ProjectContextSnapshot(BaseModel):
    """Structured, redacted context snapshot passed to AI planners and chat UI."""

    project_id: str
    project_name: str
    environment: str
    device_count: int = 0
    devices: list[dict[str, Any]] = Field(default_factory=list)
    requirement_count: int = 0
    unconfirmed_requirements: int = 0
    topology_node_count: int = 0
    topology_edge_count: int = 0
    open_drift_count: int = 0
    configuration_count: int = 0
    workflow_count: int = 0
    pending_approval_count: int = 0
    validation_run_count: int = 0
    documentation_export_count: int = 0
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ProjectContextManager:
    """Assembles bounded project state strictly via Application Services + redaction."""

    def __init__(
        self,
        *,
        project_service: ProjectService,
        inventory_service: InventoryService,
        requirement_service: RequirementService,
        topology_service: TopologyService,
        reconciliation_engine: ReconciliationEngine,
        config_engine: ConfigurationEngineService,
        workflow_service: WorkflowService,
        approval_service: ApprovalService,
        validation_engine: ValidationEngineService,
        documentation_service: DocumentationService,
        redactor: SecretRedactor,
    ) -> None:
        self._projects = project_service
        self._inventory = inventory_service
        self._requirements = requirement_service
        self._topology = topology_service
        self._reconciliation = reconciliation_engine
        self._configs = config_engine
        self._workflows = workflow_service
        self._approvals = approval_service
        self._validation = validation_engine
        self._docs = documentation_service
        self._redactor = redactor

    def build_context(
        self,
        project_id: str,
        *,
        max_devices: int = 25,
    ) -> ProjectContextSnapshot:
        """Collect bounded, secret-free context for ``project_id``."""
        project = self._projects.get_project(project_id)
        devices = self._inventory.list_devices(project_id)
        reqs = self._requirements.list_requirements(project_id)
        topo = self._topology.get_graph(project_id)
        reconciliation = self._reconciliation.list_drifts(project_id)
        configs = self._configs.list_configurations(project_id)
        workflows = self._workflows.list_project_workflows(project_id)
        approvals = self._approvals.list_approvals(project_id)
        validations = self._validation.list_runs(project_id)
        exports = self._docs.list_exports(project_id)

        bounded_devices = [
            self._redactor.redact_mapping(
                {
                    "id": dev.id,
                    "hostname": dev.hostname,
                    "vendor": dev.vendor,
                    "model": dev.model,
                    "os_version": dev.os_version,
                    "management_ip": dev.management_ip,
                    "role": dev.role,
                    "discovery_state": dev.discovery_state.value,
                }
            )
            for dev in devices[:max_devices]
        ]

        return ProjectContextSnapshot(
            project_id=project.id,
            project_name=self._redactor.redact_text(project.name),
            environment=project.environment,
            device_count=len(devices),
            devices=bounded_devices,
            requirement_count=len(reqs),
            unconfirmed_requirements=sum(
                1 for r in reqs if str(r.confirmation_status).lower() != "confirmed"
            ),
            topology_node_count=len(topo.nodes),
            topology_edge_count=len(topo.edges),
            open_drift_count=reconciliation.open_drift_count,
            configuration_count=len(configs),
            workflow_count=len(workflows),
            pending_approval_count=sum(
                1 for a in approvals if str(a.status).lower() == "pending"
            ),
            validation_run_count=len(validations),
            documentation_export_count=len(exports),
        )

"""ORM entities for all 33 NEA tables."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.models.base import Base, utc_now


class ProjectModel(Base):
    """Network project isolation root entity."""

    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("environment IN ('lab', 'production')", name="project_environment"),
        CheckConstraint(
            "status IN ('active', 'archived')",
            name="project_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="lab")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class ProjectFileModel(Base):
    """Imported project documents, diagrams, and configuration input metadata."""

    __tablename__ = "project_files"
    __table_args__ = (Index("ix_project_files_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_type: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class RequirementModel(Base):
    """Structured network requirements distinguishing confirmed vs inferred facts."""

    __tablename__ = "requirements"
    __table_args__ = (
        Index("ix_requirements_project_id", "project_id"),
        CheckConstraint(
            "confirmation_status IN ('inferred', 'confirmed', 'rejected')",
            name="requirement_confirmation_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    confirmation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="inferred"
    )
    source_file_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("project_files.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DeviceModel(Base):
    """Network device inventory item with strict three-state discovery model."""

    __tablename__ = "devices"
    __table_args__ = (
        Index("ix_devices_project_id", "project_id"),
        CheckConstraint(
            "discovery_state IN ('Discovered', 'Reachable', 'Authenticated')",
            name="device_discovery_state",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    model: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    os_version: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    management_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    role: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    discovery_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Discovered"
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    credential_vault_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DeviceCapabilityModel(Base):
    """Per-device verified/supported/unsupported capability records."""

    __tablename__ = "device_capabilities"
    __table_args__ = (
        Index("ix_device_capabilities_device_id", "device_id"),
        CheckConstraint(
            "verification_status IN ('NOT_IMPLEMENTED', 'IMPLEMENTED', 'UNIT_VERIFIED', "
            "'OFFLINE_INTEGRATION_VERIFIED', 'SIMULATOR_VERIFIED', "
            "'PHYSICAL_DEVICE_VERIFIED', 'BLOCKED')",
            name="capability_verification_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    protocol: Mapped[str] = mapped_column(String(32), nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    supported: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verification_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="NOT_IMPLEMENTED"
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class DeviceSessionModel(Base):
    """Active or historical Serial/SSH/API device connection sessions."""

    __tablename__ = "device_sessions"
    __table_args__ = (Index("ix_device_sessions_device_id", "device_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    transport_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    transcript_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeviceFactModel(Base):
    """Normalized system facts collected from discovered devices."""

    __tablename__ = "device_facts"
    __table_args__ = (Index("ix_device_facts_device_id", "device_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    serial_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    facts_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class InterfaceModel(Base):
    """Discovered or planned network device interfaces."""

    __tablename__ = "interfaces"
    __table_args__ = (Index("ix_interfaces_device_id", "device_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    mac_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    admin_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    oper_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    switchport_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class VlanModel(Base):
    """VLAN plan and discovered VLAN records per project."""

    __tablename__ = "vlans"
    __table_args__ = (
        Index("ix_vlans_project_id", "project_id"),
        CheckConstraint("vlan_id >= 1 AND vlan_id <= 4094", name="vlan_id_range"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    vlan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    purpose: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class IpAllocationModel(Base):
    """IPv4 subnet, gateway, DHCP pool, and static IP allocations."""

    __tablename__ = "ip_allocations"
    __table_args__ = (Index("ix_ip_allocations_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    vlan_ref_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True
    )
    cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    gateway_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    allocation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class TopologyNodeModel(Base):
    """Structured topology node representing expected, discovered, or verified state."""

    __tablename__ = "topology_nodes"
    __table_args__ = (
        Index("ix_topology_nodes_project_id", "project_id"),
        CheckConstraint(
            "topology_layer IN ('physical', 'logical')",
            name="topology_node_layer",
        ),
        CheckConstraint(
            "state_kind IN ('expected', 'discovered', 'verified')",
            name="topology_node_state_kind",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    topology_layer: Mapped[str] = mapped_column(String(32), nullable=False)
    state_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    pos_x: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    pos_y: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class TopologyEdgeModel(Base):
    """Structured interface link and port-mapping evidence."""

    __tablename__ = "topology_edges"
    __table_args__ = (
        Index("ix_topology_edges_project_id", "project_id"),
        CheckConstraint(
            "state_kind IN ('expected', 'discovered', 'verified')",
            name="topology_edge_state_kind",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    source_node_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("topology_nodes.id", ondelete="CASCADE"), nullable=False
    )
    target_node_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("topology_nodes.id", ondelete="CASCADE"), nullable=False
    )
    source_interface: Mapped[str] = mapped_column(String(128), nullable=False)
    target_interface: Mapped[str] = mapped_column(String(128), nullable=False)
    state_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_method: Mapped[str] = mapped_column(String(64), nullable=False, default="none")
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class ReconciliationDriftModel(Base):
    """Expected-vs-Discovered state mismatches detected prior to deployment."""

    __tablename__ = "reconciliation_drifts"
    __table_args__ = (
        Index("ix_reconciliation_drifts_project_id", "project_id"),
        CheckConstraint(
            "resolution_status IN ('open', 'accepted_update', 'blocked')",
            name="drift_resolution_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    drift_type: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_value: Mapped[str] = mapped_column(Text, nullable=False)
    discovered_value: Mapped[str] = mapped_column(Text, nullable=False)
    resolution_status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class InvestigationHypothesisModel(Base):
    """Adaptive Investigation Engine hypotheses and evidence tracking."""

    __tablename__ = "investigation_hypotheses"
    __table_args__ = (
        Index("ix_investigation_hypotheses_project_id", "project_id"),
        CheckConstraint(
            "status IN ('open', 'confirmed', 'eliminated', 'inconclusive')",
            name="hypothesis_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    skill_run_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("skill_runs.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class ConfigurationModel(Base):
    """Configuration container per project device."""

    __tablename__ = "configurations"
    __table_args__ = (Index("ix_configurations_device_id", "device_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    vendor: Mapped[str] = mapped_column(String(64), nullable=False)
    active_version_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ConfigurationVersionModel(Base):
    """Versioned rendered configuration and diff hash bound to approval tokens."""

    __tablename__ = "configuration_versions"
    __table_args__ = (Index("ix_configuration_versions_configuration_id", "configuration_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    configuration_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("configurations.id", ondelete="CASCADE"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    rendered_config: Mapped[str] = mapped_column(Text, nullable=False)
    diff_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    diff_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    preflight_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ConfigurationBackupModel(Base):
    """Pre-change and post-change redacted configuration backup metadata."""

    __tablename__ = "configuration_backups"
    __table_args__ = (Index("ix_configuration_backups_device_id", "device_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    backup_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SkillRunModel(Base):
    """Execution records for Skill Runner executions."""

    __tablename__ = "skill_runs"
    __table_args__ = (Index("ix_skill_runs_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    skill_id: Mapped[str] = mapped_column(String(128), nullable=False)
    skill_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    inputs_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    outputs_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WorkflowModel(Base):
    """Durable workflow state supporting restart recovery across eight states."""

    __tablename__ = "workflows"
    __table_args__ = (
        Index("ix_workflows_project_id", "project_id"),
        CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'PAUSED', 'BLOCKED', "
            "'WAITING_APPROVAL', 'FAILED', 'COMPLETED', 'CANCELLED')",
            name="workflow_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    skill_run_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("skill_runs.id", ondelete="SET NULL"), nullable=True
    )
    workflow_type: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    current_stage: Mapped[str] = mapped_column(String(128), nullable=False, default="initialized")
    checkpoint_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class WorkflowTaskModel(Base):
    """Individual dependency-ordered workflow step with retry and idempotency."""

    __tablename__ = "workflow_tasks"
    __table_args__ = (
        Index("ix_workflow_tasks_workflow_id", "workflow_id"),
        CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'PAUSED', 'BLOCKED', "
            "'WAITING_APPROVAL', 'FAILED', 'COMPLETED', 'CANCELLED')",
            name="workflow_task_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workflow_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    depends_on_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class WorkflowEventModel(Base):
    """Structured workflow and task event stream history."""

    __tablename__ = "workflow_events"
    __table_args__ = (Index("ix_workflow_events_workflow_id", "workflow_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    workflow_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False
    )
    task_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("workflow_tasks.id", ondelete="SET NULL"), nullable=True
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="INFO")
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ApprovalModel(Base):
    """Human approval records bound tightly to device, version, and exact diff."""

    __tablename__ = "approvals"
    __table_args__ = (
        Index("ix_approvals_project_id", "project_id"),
        CheckConstraint("approval_level IN ('L0', 'L1', 'L2', 'L3')", name="approval_level"),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'invalidated')",
            name="approval_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    workflow_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    config_version_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("configuration_versions.id", ondelete="SET NULL"), nullable=True
    )
    approval_level: Mapped[str] = mapped_column(String(8), nullable=False)
    diff_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeploymentModel(Base):
    """Approved network deployment execution plans and status."""

    __tablename__ = "deployments"
    __table_args__ = (Index("ix_deployments_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    workflow_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("workflows.id", ondelete="CASCADE"), nullable=False
    )
    approval_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("approvals.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeploymentStepModel(Base):
    """Per-device ordered deployment execution steps."""

    __tablename__ = "deployment_steps"
    __table_args__ = (Index("ix_deployment_steps_deployment_id", "deployment_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    deployment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    sequence_order: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    result_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")


class ValidationRunModel(Base):
    """Post-deployment validation execution runs."""

    __tablename__ = "validation_runs"
    __table_args__ = (Index("ix_validation_runs_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    deployment_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("deployments.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ValidationResultModel(Base):
    """Individual acceptance test verification outcomes and evidence."""

    __tablename__ = "validation_results"
    __table_args__ = (
        Index("ix_validation_results_validation_run_id", "validation_run_id"),
        CheckConstraint(
            "status IN ('PASS', 'FAIL', 'WARNING', 'NOT_TESTED', 'BLOCKED')",
            name="validation_result_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    validation_run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("validation_runs.id", ondelete="CASCADE"), nullable=False
    )
    requirement_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("requirements.id", ondelete="SET NULL"), nullable=True
    )
    test_group: Mapped[str] = mapped_column(String(64), nullable=False)
    test_name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="NOT_TESTED")
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class DocumentationExportModel(Base):
    """Generated handover document artifacts metadata."""

    __tablename__ = "documentation_exports"
    __table_args__ = (Index("ix_documentation_exports_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    export_format: Mapped[str] = mapped_column(String(32), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    redaction_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class KnowledgeItemModel(Base):
    """Verified or candidate engineering recipes indexed by skill, vendor, and firmware."""

    __tablename__ = "knowledge_items"
    __table_args__ = (
        Index("ix_knowledge_items_vendor_skill", "vendor", "skill_id"),
        CheckConstraint(
            "status IN ('EXPERIMENTAL', 'OBSERVED', 'VERIFIED', 'DEPRECATED')",
            name="knowledge_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    skill_id: Mapped[str] = mapped_column(String(128), nullable=False)
    vendor: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    firmware: Mapped[str] = mapped_column(String(128), nullable=False)
    context: Mapped[str] = mapped_column(String(255), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="EXPERIMENTAL")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_stale: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class KnowledgeEvidenceModel(Base):
    """Empirical evidence supporting knowledge promotion or deprecation."""

    __tablename__ = "knowledge_evidence"
    __table_args__ = (Index("ix_knowledge_evidence_item_id", "knowledge_item_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    knowledge_item_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("knowledge_items.id", ondelete="CASCADE"), nullable=False
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False)
    passed_regression: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CredentialMetadataModel(Base):
    """Non-secret credential vault reference metadata; never stores secret values."""

    __tablename__ = "credentials_metadata"
    __table_args__ = (Index("ix_credentials_metadata_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    vault_key: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    scope: Mapped[str] = mapped_column(String(64), nullable=False)
    username_hint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLogModel(Base):
    """Append-only immutable audit log for security, approvals, and mutations."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_project_created", "project_id", "created_at"),
        Index("ix_audit_logs_correlation_id", "correlation_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class RecoveryRecordModel(Base):
    """Persistent controlled recovery evaluations, manual guides, and rollback history."""

    __tablename__ = "recovery_records"
    __table_args__ = (Index("ix_recovery_records_project_id", "project_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    deployment_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("deployments.id", ondelete="SET NULL"), nullable=True
    )
    workflow_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("workflows.id", ondelete="SET NULL"), nullable=True
    )
    backup_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("configuration_backups.id", ondelete="SET NULL"), nullable=True
    )
    action_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    manual_guide_markdown: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ChatMessageModel(Base):
    """Durable project-scoped Native AI Chat conversation history."""

    __tablename__ = "chat_messages"
    __table_args__ = (
        Index("ix_chat_messages_project_created", "project_id", "created_at"),
        CheckConstraint(
            "role IN ('user', 'assistant', 'system', 'tool')",
            name="chat_message_role",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

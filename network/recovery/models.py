"""Pydantic v2 models for Recovery Manager and Rollback Eligibility Checker."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from transports.base import ConnectionConfig


class RecoveryActionKind(StrEnum):
    """Supported controlled recovery operations recorded in recovery_records."""

    ELIGIBILITY_CHECK = "ELIGIBILITY_CHECK"
    CONTROLLED_ROLLBACK = "CONTROLLED_ROLLBACK"
    SNAPSHOT = "SNAPSHOT"
    MANUAL_RECOVERY_GUIDE = "MANUAL_RECOVERY_GUIDE"


class RollbackEligibilityRequest(BaseModel):
    """Input evaluating whether automated rollback is safe for a target device."""

    project_id: str
    device_id: str
    deployment_id: str | None = None
    workflow_id: str | None = None
    backup_id: str | None = None
    has_out_of_band_access: bool = False
    management_reachable: bool = True
    affects_management_plane: bool = False
    dependent_device_ids: list[str] = Field(default_factory=list)
    save_mechanism: str = Field(default="running-to-startup", min_length=2, max_length=64)


class RollbackEligibilityResult(BaseModel):
    """Deterministic safety assessment for rollback plus Manual Recovery Guide if unsafe."""

    record_id: str
    project_id: str
    device_id: str
    backup_id: str | None = None
    eligible: bool
    risk_level: str
    blocking_reasons: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    checks: dict[str, bool] = Field(default_factory=dict)
    manual_recovery_guide: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ControlledRollbackRequest(BaseModel):
    """Approved request to execute a controlled device configuration restore."""

    project_id: str
    device_id: str
    approval_id: str
    deployment_id: str | None = None
    workflow_id: str | None = None
    backup_id: str | None = None
    connection_config: ConnectionConfig
    has_out_of_band_access: bool = False
    management_reachable: bool = True
    affects_management_plane: bool = False
    dependent_device_ids: list[str] = Field(default_factory=list)
    save_mechanism: str = Field(default="running-to-startup", min_length=2, max_length=64)


class SnapshotRequest(BaseModel):
    """Request storing a redacted device configuration snapshot."""

    project_id: str
    device_id: str
    content: str = Field(min_length=1)
    deployment_id: str | None = None
    workflow_id: str | None = None


class RecoveryRecordDTO(BaseModel):
    """Persistent recovery action, snapshot, or manual guide record."""

    id: str
    project_id: str
    device_id: str | None = None
    deployment_id: str | None = None
    workflow_id: str | None = None
    backup_id: str | None = None
    action_kind: str
    eligible: bool
    status: str
    reason: str
    manual_guide_markdown: str | None = None
    created_at: datetime

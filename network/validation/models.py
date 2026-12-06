"""Pydantic v2 models for NEA 6-group Post-Deployment Validation Engine."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from transports.base import ConnectionConfig


class ValidationGroup(StrEnum):
    """Canonical six validation groups required by Phase 9."""

    DEVICE = "DEVICE"
    VLAN = "VLAN"
    ROUTING = "ROUTING"
    SERVICES = "SERVICES"
    SECURITY = "SECURITY"
    END_TO_END = "END_TO_END"


class ValidationStatus(StrEnum):
    """Canonical five validation statuses matching SQLite check constraint."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_TESTED = "NOT_TESTED"
    BLOCKED = "BLOCKED"


class ValidationTargetSpec(BaseModel):
    """Optional live/mock target probe specification for post-change verification."""

    device_id: str
    connection_config: ConnectionConfig | None = None
    expectations: dict[str, Any] = Field(default_factory=dict)


class ValidationCheckSpec(BaseModel):
    """Explicit acceptance or state verification check linked to a requirement."""

    test_group: ValidationGroup
    test_name: str = Field(min_length=2, max_length=200)
    requirement_id: str | None = None
    device_id: str | None = None
    expected_result: str = Field(min_length=1, max_length=500)
    expected_vlan_id: int | None = None
    expected_interface: str | None = None
    expected_route_prefix: str | None = None
    require_authenticated: bool = True


class ValidationRunRequest(BaseModel):
    """Input payload triggering a 6-group post-deployment validation run."""

    project_id: str
    deployment_id: str | None = None
    workflow_id: str | None = None
    offline_only: bool = True
    targets: list[ValidationTargetSpec] = Field(default_factory=list)
    checks: list[ValidationCheckSpec] = Field(default_factory=list)


class ValidationResultDTO(BaseModel):
    """Individual validation outcome with provenance, evidence, and requirement link."""

    id: str
    validation_run_id: str
    requirement_id: str | None = None
    device_id: str | None = None
    test_group: ValidationGroup
    test_name: str
    expected_result: str
    actual_result: str
    status: ValidationStatus
    evidence: str
    source: str
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ValidationRunDTO(BaseModel):
    """Complete validation run summary grouped by status and validation group."""

    id: str
    project_id: str
    deployment_id: str | None = None
    workflow_id: str | None = None
    started_at: datetime
    completed_at: datetime | None = None
    counts_by_status: dict[str, int] = Field(default_factory=dict)
    counts_by_group: dict[str, dict[str, int]] = Field(default_factory=dict)
    results: list[ValidationResultDTO] = Field(default_factory=list)

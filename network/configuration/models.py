"""Pydantic v2 models for Configuration Engine, Preflight, Diff, Versioning, and Backup."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from network.planning.models import NetworkBlueprint


class ConfigRiskLevel(StrEnum):
    """Risk classification mapped directly to NEA L1-L3 Approval Tiers."""

    LOW = "L1"
    MEDIUM = "L2"
    HIGH = "L3"


class PreflightResult(BaseModel):
    """Pre-generation validation verifying device identity, capability, and reconciliation."""

    passed: bool
    device_id: str
    vendor: str
    blockers: list[str] = Field(default_factory=list)


class ConfigRenderRequest(BaseModel):
    """Request payload for rendering and versioning a device configuration."""

    device_id: str
    blueprint: NetworkBlueprint
    current_config: str = ""
    allow_unreconciled: bool = False


class RenderedConfigDTO(BaseModel):
    """Versioned rendered configuration paired with unified diff and risk metadata."""

    configuration_id: str
    version_id: str
    project_id: str
    device_id: str
    vendor: str
    version_number: int
    rendered_config: str
    diff_text: str
    diff_hash: str
    preflight_passed: bool
    syntax_valid: bool
    syntax_errors: list[str] = Field(default_factory=list)
    risk_level: ConfigRiskLevel
    approval_tier_required: str
    knowledge_hints: list[str] = Field(default_factory=list)
    vendor_doc_references: list[str] = Field(default_factory=list)
    created_at: datetime


class ConfigBackupDTO(BaseModel):
    """Sanitized configuration backup metadata stored in database and filesystem."""

    id: str
    project_id: str
    device_id: str
    backup_kind: str
    storage_path: str
    sha256: str
    created_at: datetime

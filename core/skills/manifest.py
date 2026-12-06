"""Pydantic v2 schema and validator for NEA Skill Manifests."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from core.exceptions import ValidationError
from security.access_control.permissions import ApprovalLevel

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_SKILL_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class TriggerConditions(BaseModel):
    """Intent and keyword conditions used to match a Skill."""

    intents: list[str] = Field(min_length=1)


class PermissionLevelSpec(BaseModel):
    """Permission and approval constraints enforced by Skill Runner."""

    default_mode: Literal["read_only", "plan_and_prepare"]
    allow_configuration_changes: bool
    require_approval_for_changes: bool = True
    max_approval_tier: ApprovalLevel

    @model_validator(mode="after")
    def validate_approval_invariants(self) -> PermissionLevelSpec:
        """Disallow configuration change permissions without mandatory approval."""
        if self.allow_configuration_changes and not self.require_approval_for_changes:
            raise ValueError(
                "Skills that allow configuration changes must set "
                "require_approval_for_changes=true"
            )
        if not self.require_approval_for_changes and self.default_mode != "read_only":
            raise ValueError("Non-read-only skills cannot disable approval requirements")
        return self


class ApprovalGateSpec(BaseModel):
    """Approval gate declaration inside a Skill workflow."""

    gate_id: str = Field(min_length=2, max_length=128)
    stage: str | None = Field(default=None, max_length=128)
    required_when: str | None = Field(default=None, max_length=255)
    level: str = Field(min_length=2, max_length=32)


class SkillFailureHandling(BaseModel):
    """Failure recovery and safety limits for a Skill."""

    on_missing_credentials: str | None = None
    on_scope_exceeded: str | None = None
    on_reconciliation_drift: str | None = None
    on_device_failure: str | None = None
    max_investigation_steps: int | None = Field(default=None, ge=1, le=100)
    preserve_checkpoint_on_restart: bool = True


class SupportedDeviceMatrix(BaseModel):
    """Declared vendor coverage grouped by rollout wave."""

    wave_1: list[str] = Field(min_length=1)
    wave_2: list[str] = Field(default_factory=list)


class SkillManifest(BaseModel):
    """Canonical 15-field NEA Skill Manifest contract."""

    id: str
    version: str
    name: str = Field(min_length=2, max_length=128)
    display_name: str = Field(min_length=2, max_length=200)
    category: str = Field(min_length=2, max_length=64)
    trigger_conditions: TriggerConditions
    required_inputs: list[str] = Field(min_length=1)
    optional_inputs: list[str] = Field(default_factory=list)
    preconditions: list[str] = Field(min_length=1)
    capabilities: list[str] = Field(min_length=1)
    allowed_tools: list[str] = Field(min_length=1)
    permission_level: PermissionLevelSpec
    workflow_definition: str = Field(min_length=3, max_length=128)
    approval_gates: list[ApprovalGateSpec] = Field(min_length=1)
    expected_outputs: list[str] = Field(min_length=1)
    failure_handling: SkillFailureHandling
    acceptance_tests: list[str] = Field(min_length=1)
    supported_device_matrix: SupportedDeviceMatrix

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        """Require lowercase kebab-case identifiers."""
        if not _SKILL_ID_RE.match(value):
            raise ValueError("skill id must be lowercase kebab-case")
        return value

    @field_validator("version")
    @classmethod
    def validate_semver(cls, value: str) -> str:
        """Require semantic versioning (X.Y.Z)."""
        if not _SEMVER_RE.match(value):
            raise ValueError("skill version must match SemVer X.Y.Z")
        return value


class SkillManifestDocument(BaseModel):
    """Top-level YAML wrapper expecting a root ``skill`` key."""

    skill: SkillManifest


def validate_skill_manifest(data: dict[str, Any]) -> SkillManifest:
    """Validate a raw dictionary as a NEA ``SkillManifest``.

    Args:
        data: Dictionary containing either root ``skill`` wrapper or direct fields.

    Returns:
        Validated ``SkillManifest``.

    Raises:
        ValidationError: If manifest structure or invariants fail validation.
    """
    try:
        if "skill" in data and isinstance(data["skill"], dict):
            return SkillManifestDocument.model_validate(data).skill
        return SkillManifest.model_validate(data)
    except Exception as exc:
        raise ValidationError(f"Invalid Skill Manifest: {exc}") from exc


def load_skill_manifest_yaml(path: Path) -> SkillManifest:
    """Load and validate a YAML Skill Manifest from disk."""
    if not path.is_file():
        raise ValidationError(f"Skill manifest file not found: {path}")
    try:
        with path.open("r", encoding="utf-8") as handle:
            parsed = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ValidationError(f"Malformed YAML in skill manifest '{path}': {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValidationError(f"Skill manifest '{path}' must deserialize to a mapping")
    return validate_skill_manifest(parsed)

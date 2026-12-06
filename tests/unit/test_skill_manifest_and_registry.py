"""Unit tests for Skill Manifest Pydantic schema validation and SkillRegistry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from core.exceptions import ConflictError, NotFoundError, ValidationError
from core.skills import SkillRegistry, load_skill_manifest_yaml, validate_skill_manifest


@pytest.mark.unit
def test_builtin_core_skill_manifests_load_and_validate() -> None:
    """Both core Skill manifests validate cleanly and register in SkillRegistry."""
    root = Path(__file__).resolve().parents[2]
    skills_dir = root / "configs" / "skills"

    registry = SkillRegistry()
    count = registry.load_directory(skills_dir)

    assert count == 2
    ids = [skill.id for skill in registry.list_all()]
    assert ids == ["incident-investigation", "network-deployment"]

    incident = registry.get("incident-investigation")
    assert incident.permission_level.default_mode == "read_only"
    assert incident.permission_level.allow_configuration_changes is False

    deployment = registry.get("network-deployment")
    assert deployment.permission_level.default_mode == "plan_and_prepare"
    assert deployment.permission_level.require_approval_for_changes is True

    matched = registry.find_by_intent("diagnose_unknown_network_incident")
    assert [m.id for m in matched] == ["incident-investigation"]


@pytest.mark.unit
@pytest.mark.security
def test_skill_manifest_rejects_unapproved_config_write_and_bad_versions(
    tmp_path: Path,
) -> None:
    """Manifest validator rejects config writes without approval and invalid SemVer."""
    root = Path(__file__).resolve().parents[2]
    base_path = root / "configs" / "skills" / "network_deployment.yaml"
    with base_path.open("r", encoding="utf-8") as handle:
        raw_doc: dict[str, Any] = yaml.safe_load(handle)

    # Attempt to allow configuration changes while disabling approval
    unsafe_doc = yaml.safe_load(yaml.safe_dump(raw_doc))
    unsafe_doc["skill"]["permission_level"]["require_approval_for_changes"] = False
    with pytest.raises(ValidationError):
        validate_skill_manifest(unsafe_doc)

    # Invalid SemVer version
    bad_ver = yaml.safe_load(yaml.safe_dump(raw_doc))
    bad_ver["skill"]["version"] = "v1"
    with pytest.raises(ValidationError):
        validate_skill_manifest(bad_ver)

    # Missing file
    with pytest.raises(ValidationError):
        load_skill_manifest_yaml(tmp_path / "does_not_exist.yaml")


@pytest.mark.unit
def test_skill_registry_rejects_duplicates_and_unknown_ids() -> None:
    """SkillRegistry raises ConflictError on duplicates and NotFoundError on missing IDs."""
    root = Path(__file__).resolve().parents[2]
    manifest = load_skill_manifest_yaml(
        root / "configs" / "skills" / "incident_investigation.yaml"
    )
    registry = SkillRegistry()
    registry.register(manifest)

    with pytest.raises(ConflictError):
        registry.register(manifest)

    with pytest.raises(NotFoundError):
        registry.get("nonexistent-skill")

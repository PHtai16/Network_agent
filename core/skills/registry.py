"""In-memory Skill Registry managing validated NEA Skill Manifests."""

from __future__ import annotations

from pathlib import Path

from core.exceptions import ConflictError, NotFoundError
from core.skills.manifest import SkillManifest, load_skill_manifest_yaml


class SkillRegistry:
    """Registry holding validated Skill definitions without executing network tools directly."""

    def __init__(self) -> None:
        self._skills: dict[str, SkillManifest] = {}

    def register(self, manifest: SkillManifest) -> None:
        """Register a validated Skill Manifest; rejects duplicate IDs."""
        if manifest.id in self._skills:
            raise ConflictError(f"Skill '{manifest.id}' is already registered")
        self._skills[manifest.id] = manifest

    def load_directory(self, directory: Path) -> int:
        """Load and register all ``*.yaml``/``*.yml`` manifests in ``directory``."""
        if not directory.is_dir():
            return 0
        loaded = 0
        for manifest_path in sorted(directory.glob("*.y*ml")):
            if manifest_path.suffix.lower() not in (".yaml", ".yml"):
                continue
            manifest = load_skill_manifest_yaml(manifest_path)
            self.register(manifest)
            loaded += 1
        return loaded

    def get(self, skill_id: str) -> SkillManifest:
        """Return registered Skill Manifest by ID or raise ``NotFoundError``."""
        if skill_id not in self._skills:
            raise NotFoundError(f"Skill '{skill_id}' is not registered")
        return self._skills[skill_id]

    def list_all(self) -> list[SkillManifest]:
        """Return all registered Skills sorted by ID."""
        return [self._skills[key] for key in sorted(self._skills)]

    def find_by_intent(self, intent: str) -> list[SkillManifest]:
        """Return registered Skills matching an intent identifier."""
        return [
            skill
            for skill in self.list_all()
            if intent in skill.trigger_conditions.intents
        ]

"""Validation tests for V2.6 Antigravity plugin bundle & multi-floor sample manifest."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from drivers.base.registry import build_default_registries
from network.field.service import BatchDeployManifest, FieldOperationsService
from network.inventory.field_inventory import FieldDeviceInventory, FieldDeviceRecord
from security.credentials.vault import CredentialVaultService, InMemoryCredentialBackend
from security.redaction.redactor import SecretRedactor
from transports.session_manager.manager import ConnectionSessionManager

_APPROVED_PLUGIN_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "logo",
        "suggestedPrompts",
        "displayName",
        "version",
        "author",
        "homepage",
        "repository",
        "disabled",
    }
)
_SECRET_LEAK_RE = re.compile(
    r"(?i)(StrongUserP@ss|admin123|cisco123|password\s*[:=]\s*['\"]?[^<\s])"
)


def test_antigravity_plugin_bundle_matches_plugin_specification() -> None:
    plugin_dir = Path("plugin/nea-network")
    manifest_file = plugin_dir / "plugin.json"
    assert manifest_file.is_file()

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert set(manifest.keys()).issubset(_APPROVED_PLUGIN_KEYS)
    assert manifest["name"] == "nea-network"
    assert len(manifest["suggestedPrompts"]) == 3

    logo_file = plugin_dir / manifest["logo"]
    assert logo_file.is_file()
    assert "<svg" in logo_file.read_text(encoding="utf-8")

    mcp_cfg = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
    assert "nea-network" in mcp_cfg["mcpServers"]
    srv = mcp_cfg["mcpServers"]["nea-network"]
    assert srv["args"] == ["-m", "apps.mcp_server.server"]
    assert not _SECRET_LEAK_RE.search(json.dumps(mcp_cfg))

    rules_text = (plugin_dir / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    assert not rules_text.lstrip().startswith("---"), "Plugin rules/AGENTS.md must omit frontmatter"

    for skill_name in (
        "nea-troubleshoot",
        "nea-configure",
        "nea-multi-floor-deploy",
        "nea-backup-audit",
    ):
        skill_file = plugin_dir / "skills" / skill_name / "SKILL.md"
        assert skill_file.is_file()
        skill_text = skill_file.read_text(encoding="utf-8")
        assert skill_text.startswith("---\n")
        assert f"name: {skill_name}" in skill_text

    assert Path("scripts/install_antigravity_plugin.ps1").is_file()
    installer_text = Path("scripts/install_antigravity_plugin.ps1").read_text(encoding="utf-8")
    assert "UTF8Encoding($false)" in installer_text
    assert Path("docs/LAB_VERIFICATION_GUIDE.md").is_file()


def test_sample_multi_floor_camera_manifest_stages_cleanly(tmp_path: Path) -> None:
    manifest_path = Path("examples/multi_floor_camera/manifest.yaml")
    assert manifest_path.is_file()

    parsed = BatchDeployManifest.model_validate(
        yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    )
    assert [s.step_id for s in parsed.steps] == ["floor3", "floor2", "core"]

    redactor = SecretRedactor()
    inv = FieldDeviceInventory(tmp_path / "devices.yaml")
    for dev_name, host, floor in (
        ("floor3-sw", "10.99.0.13", "F3"),
        ("floor2-sw", "10.99.0.12", "F2"),
        ("core-sw", "10.99.0.1", "F1"),
    ):
        inv.upsert_device(
            FieldDeviceRecord(
                name=dev_name,
                host=host,
                vendor="cisco",
                floor=floor,
                username="netops",
                vault_key="sample-key",
            )
        )
    vault = CredentialVaultService(backend=InMemoryCredentialBackend(), redactor=redactor)
    dr, cr = build_default_registries()
    sm = ConnectionSessionManager(transcripts_dir=tmp_path / "tr", redactor=redactor)
    ops = FieldOperationsService(
        runtime_dir=tmp_path,
        inventory=inv,
        vault_service=vault,
        redactor=redactor,
        driver_registry=dr,
        capability_registry=cr,
        session_manager=sm,
    )
    staged_plan = ops.stage_batch_plan(manifest_path)
    assert len(staged_plan.staged_changes) == 3
    assert all(ch.syntax_valid for ch in staged_plan.staged_changes)
    assert staged_plan.execution_order.index("floor3") < staged_plan.execution_order.index("core")
    assert staged_plan.execution_order.index("floor2") < staged_plan.execution_order.index("core")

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
        "network-troubleshooting",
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

    # Pilot V3.0 Skill contract & exact MCP tool-name validation
    mcp_source = Path("apps/mcp_server/server.py").read_text(encoding="utf-8")
    registered_tools = set(re.findall(r'name="(nea_[a-z0-9_]+)"', mcp_source))
    assert len(registered_tools) == 48

    pilot_path = plugin_dir / "skills" / "network-troubleshooting" / "SKILL.md"
    pilot_text = pilot_path.read_text(encoding="utf-8")
    frontmatter_raw = pilot_text.split("---", 2)[1]
    pilot_fm = yaml.safe_load(frontmatter_raw)
    assert pilot_fm["name"] == "network-troubleshooting"
    assert isinstance(pilot_fm["description"], str) and len(pilot_fm["description"]) > 40
    for step_idx in range(1, 8):
        assert f"Bước {step_idx}." in pilot_text
    assert "Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm:" in pilot_text
    assert not _SECRET_LEAK_RE.search(pilot_text)
    pilot_tools = set(re.findall(r"\b(nea_[a-z0-9_]+)\b", pilot_text))
    assert pilot_tools
    assert pilot_tools.issubset(registered_tools)

    # V3.0 48-tool MCP audit map must account for every registered tool with zero phantom tools
    audit_path = Path("docs/MCP_TOOL_AUDIT_V3.md")
    assert audit_path.is_file()
    audit_text = audit_path.read_text(encoding="utf-8")
    audit_tools = set(re.findall(r"`(nea_[a-z0-9_]+)`", audit_text))
    assert audit_tools == registered_tools

    assert Path("scripts/install_antigravity_plugin.ps1").is_file()
    installer_text = Path("scripts/install_antigravity_plugin.ps1").read_text(encoding="utf-8")
    assert "UTF8Encoding($false)" in installer_text
    assert 'Where-Object { $_.Name -ne ".runtime" }' in installer_text
    assert "NEA_DATABASE_URL" in installer_text
    mcp_cfg = json.loads(Path("plugin/nea-network/mcp_config.json").read_text(encoding="utf-8"))
    assert "NEA_DATABASE_URL" in mcp_cfg["mcpServers"]["nea-network"]["env"]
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

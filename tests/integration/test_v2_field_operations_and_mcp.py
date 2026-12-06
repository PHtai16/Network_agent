"""Integration tests for V2.4 AntiLockout, FieldOperationsService, Batch DAG & Field MCP."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import SecretStr

from apps.mcp_server.server import NEAMCPServer
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    ValidationError,
)
from network.configuration.anti_lockout import AntiLockoutAnalyzer
from network.inventory.field_inventory import FieldDeviceRecord
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    DeviceTransport,
    TransportType,
)


class _MockFieldTransport(DeviceTransport):
    def __init__(self, config: ConnectionConfig, *, fail_hosts: set[str] | None = None) -> None:
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._fail_hosts = fail_hosts or set()
        self.applied_batches: list[list[str]] = []

    @property
    def transport_type(self) -> TransportType:
        return self.config.transport_type

    @property
    def target_key(self) -> str:
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        _ = (secret, enable_secret)
        if self.config.host in self._fail_hosts:
            raise TimeoutError(f"Simulated unreachable host {self.config.host}")
        self.state = ConnectionState.CONNECTED

    def disconnect(self) -> None:
        self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        return self.state == ConnectionState.CONNECTED

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        _ = timeout_seconds
        cmd = command.lower()
        if "show version" in cmd:
            out = "Cisco IOS XE Software, Version 17.9.4a\nCORE-SW# "
        elif "show running-config" in cmd:
            out = "hostname CORE-SW\nenable secret LiveSecret!123\ninterface Vlan10\n"
        elif "err-disabled" in cmd:
            out = "Gi1/0/8   CAM_08    err-disabled   10   bpduguard"
        elif "cdp neighbors" in cmd:
            out = "Device ID: FLOOR3-SW\nIP address: 10.20.0.13\nInterface: Gi1/0/24"
        elif "power inline" in cmd:
            out = "Gi1/0/10  on   15.4   fault check"
        elif "interfaces status" in cmd:
            out = "Gi1/0/1  UPLINK  connected  trunk\nGi1/0/2  PORT2  notconnect  10"
        else:
            out = "OK"
        return CommandResult(
            command=command,
            output=out,
            success=True,
            exit_code=0,
            transport_type=self.config.transport_type,
        )

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        _ = timeout_seconds
        self.applied_batches.append(list(commands))
        return [
            CommandResult(
                command=cmd,
                output="OK",
                success=True,
                exit_code=0,
                transport_type=self.config.transport_type,
            )
            for cmd in commands
        ]


def test_anti_lockout_analyzer_detects_all_management_cut_vectors() -> None:
    analyzer = AntiLockoutAnalyzer()
    mt_report = analyzer.analyze(
        ["/interface/bridge/set bridge vlan-filtering=yes"],
        vendor="mikrotik",
    )
    assert mt_report.risk_level == "CRITICAL"
    assert mt_report.requires_extra_caution is True
    assert any(w.category == "mikrotik_bridge_vlan_filtering" for w in mt_report.warnings)

    cisco_report = analyzer.analyze(
        [
            "interface Vlan10",
            "ip address 10.10.10.2 255.255.255.0",
            "switchport trunk allowed vlan 20",
            "ip route 0.0.0.0 0.0.0.0 10.10.10.1",
            "line vty 0 4",
            "transport input ssh",
            "shutdown",
        ],
        vendor="cisco",
        management_vlan=10,
    )
    cats = {w.category for w in cisco_report.warnings}
    assert "management_ip_change" in cats
    assert "trunk_or_mgmt_vlan" in cats
    assert "default_route_or_routing" in cats
    assert "firewall_or_mgmt_access" in cats
    assert "interface_disable" in cats
    assert "reload in 10" in cisco_report.recommended_safety_mechanism


def test_field_ops_triage_stage_apply_and_batch_dag_cascade(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="sw-ssh-pw",
                scope="ssh",
                secret_value=SecretStr("FieldVaultPass!88"),
                username_hint="netadmin",
            )
        )
        # Override transport factory to use mock transport (simulate 10.20.0.12 failing)
        container.field_ops._transport_factory = lambda cfg: _MockFieldTransport(
            cfg, fail_hosts={"10.20.0.12"}
        )

        # Register Wave 1 & Wave 2 personal field devices
        container.field_ops.upsert_device(
            FieldDeviceRecord(
                name="core-sw",
                host="10.20.0.1",
                vendor="cisco",
                role="core",
                floor="F1",
                username="netadmin",
                vault_key="sw-ssh-pw",
            )
        )
        container.field_ops.upsert_device(
            FieldDeviceRecord(
                name="floor2-sw",
                host="10.20.0.12",
                vendor="cisco",
                role="access",
                floor="F2",
                username="netadmin",
                vault_key="sw-ssh-pw",
            )
        )
        container.field_ops.upsert_device(
            FieldDeviceRecord(
                name="floor3-sw",
                host="10.20.0.13",
                vendor="cisco",
                role="access",
                floor="F3",
                username="netadmin",
                vault_key="sw-ssh-pw",
            )
        )
        container.field_ops.upsert_device(
            FieldDeviceRecord(
                name="junos-edge",
                host="10.20.0.20",
                vendor="juniper",
                role="switch",
                username="netadmin",
                vault_key="sw-ssh-pw",
            )
        )

        # 1. Triage device collects anomalies, neighbors & saves redacted Markdown
        triage = container.field_ops.triage_device(device_name="core-sw", save_markdown=True)
        assert triage.detected_vendor == "cisco"
        assert "10.20.0.13" in triage.neighbor_ips
        finding_cats = {f.category for f in triage.findings}
        assert "err_disabled" in finding_cats
        assert "poe_fault" in finding_cats
        assert triage.report_path is not None
        triage_md = Path(triage.report_path).read_text(encoding="utf-8")
        assert "LiveSecret!123" not in triage_md

        # Read-only guard blocks write commands in run_show
        with pytest.raises(AuthorizationError):
            container.field_ops.run_show(["conf t"], device_name="core-sw")

        # 2. Stage & Apply with confirmation, wrong hash block, replay block & Wave 2 block
        staged = container.field_ops.stage_config(
            "core-sw",
            commands=["vlan 20", "name CAMERA"],
            verify_commands=["show vlan brief"],
            description="Add camera VLAN",
        )
        assert staged.syntax_valid is True

        with pytest.raises(ApprovalRequiredError):
            container.field_ops.apply_staged_config(
                staged.change_id,
                confirm_diff_hash=staged.diff_hash,
                confirmed_by_human=False,
            )

        with pytest.raises(ApprovalInvalidatedError):
            container.field_ops.apply_staged_config(
                staged.change_id,
                confirm_diff_hash="00000000badhash",
                confirmed_by_human=True,
            )

        w2_staged = container.field_ops.stage_config(
            "junos-edge",
            commands=["set vlans CAM vlan-id 20"],
        )
        with pytest.raises(ValidationError):
            container.field_ops.apply_staged_config(
                w2_staged.change_id,
                confirm_diff_hash=w2_staged.diff_hash,
                confirmed_by_human=True,
            )

        applied = container.field_ops.apply_staged_config(
            staged.change_id,
            confirm_diff_hash=staged.diff_hash,
            confirmed_by_human=True,
            enable_safety_timer=True,
        )
        assert applied.status == "applied"
        assert applied.backup_path is not None
        assert REDACTED_TOKEN in Path(applied.backup_path).read_text(encoding="utf-8")
        assert len(applied.verify_results) == 1

        # Replay of applied change is blocked cleanly
        with pytest.raises(ApprovalInvalidatedError):
            container.field_ops.apply_staged_config(
                staged.change_id,
                confirm_diff_hash=staged.diff_hash,
                confirmed_by_human=True,
            )

        # 3. Dynamic config staging in ConfigurationEngineService
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Dynamic V2 Proj", environment="lab")
        )
        c_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="core-sw",
                vendor="cisco",
                management_ip="10.20.0.1",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        dyn = container.config_engine.stage_dynamic_config(
            project_id=proj.id,
            device_id=c_dev.id,
            candidate_lines=["interface GigabitEthernet1/0/10", "power inline auto"],
        )
        assert dyn.syntax_valid is True
        assert dyn.version_number == 1

        # 4. Multi-floor Batch DAG: floor3 succeeds, floor2 fails -> core becomes BLOCKED
        manifest_dir = tmp_path / "batch_cam"
        manifest_dir.mkdir(parents=True, exist_ok=True)
        (manifest_dir / "f3.cfg").write_text("vlan 20\nname CAMERA\n", encoding="utf-8")
        (manifest_dir / "f2.cfg").write_text("vlan 20\nname CAMERA\n", encoding="utf-8")
        (manifest_dir / "core.cfg").write_text("vlan 20\nname CAMERA\n", encoding="utf-8")
        manifest_path = manifest_dir / "manifest.yaml"
        manifest_path.write_text(
            yaml.safe_dump(
                {
                    "name": "3-Floor Camera Rollout",
                    "environment": "lab",
                    "steps": [
                        {
                            "step_id": "core",
                            "device_name": "core-sw",
                            "config_file": "core.cfg",
                            "depends_on": ["floor2", "floor3"],
                        },
                        {
                            "step_id": "floor3",
                            "device_name": "floor3-sw",
                            "config_file": "f3.cfg",
                        },
                        {
                            "step_id": "floor2",
                            "device_name": "floor2-sw",
                            "config_file": "f2.cfg",
                        },
                    ],
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )

        staged_plan = container.field_ops.stage_batch_plan(manifest_path)
        assert staged_plan.execution_order.index("floor3") < staged_plan.execution_order.index(
            "core"
        )
        assert staged_plan.execution_order.index("floor2") < staged_plan.execution_order.index(
            "core"
        )

        dry = container.field_ops.execute_batch_plan(
            staged_plan.plan_id,
            confirm_plan_hash=staged_plan.plan_hash,
            confirmed_by_human=False,
            dry_run=True,
        )
        assert dry.dry_run_count == 3

        exec_res = container.field_ops.execute_batch_plan(
            staged_plan.plan_id,
            confirm_plan_hash=staged_plan.plan_hash,
            confirmed_by_human=True,
            dry_run=False,
        )
        by_step = {r.step_id: r for r in exec_res.results}
        assert by_step["floor3"].status == "PASS"
        assert by_step["floor2"].status == "FAIL"
        assert by_step["core"].status == "BLOCKED"

        # 5. In-process MCP calls for new Field tools
        container.field_docs._notes_dir = tmp_path / "mcp_notes"
        mcp = NEAMCPServer(container)
        search_res = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "nea_search_vendor_docs",
                    "arguments": {"vendor": "cisco", "query": "power inline", "limit": 2},
                },
            }
        )
        assert search_res is not None
        assert len(search_res["result"]["structuredContent"]["hits"]) >= 1

        note_res = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "nea_save_field_note",
                    "arguments": {
                        "title": "Camera PoE Drop Note",
                        "vendor": "cisco",
                        "symptom": "Camera offline with enable secret HiddenFieldSecret!",
                        "root_cause": "PoE budget exceeded",
                        "fix_commands": ["show power inline"],
                    },
                },
            }
        )
        assert note_res is not None
        note_path = Path(note_res["result"]["structuredContent"]["note_path"])
        assert "HiddenFieldSecret!" not in note_path.read_text(encoding="utf-8")
    finally:
        container.shutdown()


@pytest.mark.integration
def test_v2_field_mcp_tools_over_real_stdio_subprocess(tmp_path: Path) -> None:
    runtime_dir = tmp_path / "mcp_v2_rt"
    db_file = runtime_dir / "mcp_v2.db"
    env = os.environ.copy()
    env["NEA_ENV"] = "test"
    env["NEA_RUNTIME_DIR"] = str(runtime_dir)
    env["NEA_DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["PYTHONUNBUFFERED"] = "1"

    repo_root = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "apps.mcp_server.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(repo_root),
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(
        req_id: int | None,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        assert proc.stdin is not None and proc.stdout is not None
        frame: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if req_id is not None:
            frame["id"] = req_id
        if params is not None:
            frame["params"] = params
        proc.stdin.write((json.dumps(frame) + "\n").encode("utf-8"))
        proc.stdin.flush()
        if req_id is None:
            return None
        line = proc.stdout.readline().decode("utf-8")
        if not line:
            err_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise AssertionError(f"MCP subprocess exited early; stderr={err_out}")
        return dict(json.loads(line))

    try:
        assert rpc(1, "initialize", {"protocolVersion": "2024-11-05"}) is not None
        rpc(None, "notifications/initialized", {})
        tools_resp = rpc(2, "tools/list", {})
        assert tools_resp is not None
        names = {t["name"] for t in tools_resp["result"]["tools"]}
        expected_v2 = {
            "nea_upsert_device",
            "nea_list_com_ports",
            "nea_run_show",
            "nea_ssh_jump_show",
            "nea_get_running_config",
            "nea_triage_device",
            "nea_backup_config",
            "nea_list_backups",
            "nea_diff_configs",
            "nea_stage_config",
            "nea_apply_staged_config",
            "nea_stage_batch_plan",
            "nea_execute_batch_plan",
            "nea_rollback_or_guide",
            "nea_export_report",
            "nea_search_vendor_docs",
            "nea_save_field_note",
        }
        assert expected_v2.issubset(names)

        up = rpc(
            3,
            "tools/call",
            {
                "name": "nea_upsert_device",
                "arguments": {
                    "device": {
                        "name": "lab-gw",
                        "host": "192.168.88.1",
                        "vendor": "mikrotik",
                        "username": "admin",
                        "vault_key": "mt-vault",
                    }
                },
            },
        )
        assert up is not None
        assert up["result"]["structuredContent"]["device"]["name"] == "lab-gw"

        devs = rpc(4, "tools/call", {"name": "nea_list_devices", "arguments": {}})
        assert devs is not None
        assert any(d["name"] == "lab-gw" for d in devs["result"]["structuredContent"]["devices"])
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=10)

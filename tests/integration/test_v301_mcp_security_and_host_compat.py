"""V3.0.1 integration tests: MCP security, out-of-band approval, and Host Skill compat."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import SecretStr
from sqlalchemy import select

from apps.api.cli import main as cli_main
from apps.mcp_server.server import NEAMCPServer
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.exceptions import TimeoutError as NEATimeoutError
from core.exceptions import ValidationError
from database.models import AuditLogModel
from database.session import session_scope
from network.field.service import (
    FieldApprovalRecord,
    OperatorConfirmationProof,
    StagedChangeRecord,
    format_approval_challenge_phrase,
)
from network.inventory.field_inventory import FieldDeviceRecord
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    DeviceTransport,
    TransportType,
)


class _HostMockTransport(DeviceTransport):
    def __init__(
        self,
        config: ConnectionConfig,
        *,
        fail_hosts: set[str] | None = None,
        timeout_on_push_hosts: set[str] | None = None,
    ) -> None:
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._fail_hosts = fail_hosts or set()
        self._timeout_on_push_hosts = timeout_on_push_hosts or set()
        self.pushed_commands: list[list[str]] = []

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
            raise NEATimeoutError(f"Simulated unreachable host {self.config.host}")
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
        out = (
            "hostname TEST-SW\nenable secret SecretInConfig!\ninterface Vlan20\n"
            if "running-config" in command.lower()
            else "VLAN 20 active"
        )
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
        if self.config.host in self._timeout_on_push_hosts:
            raise NEATimeoutError(f"SSH timeout pushing config to {self.config.host}")
        self.pushed_commands.append(list(commands))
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


@pytest.mark.integration
def test_v301_stdio_mcp_discovery_skill_portability_and_fail_closed_writes(
    tmp_path: Path,
) -> None:
    runtime_dir = tmp_path / "mcp_v301_rt"
    db_file = runtime_dir / "mcp_v301.db"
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
        init_resp = rpc(1, "initialize", {"protocolVersion": "2024-11-05"})
        assert init_resp is not None and "result" in init_resp
        rpc(None, "notifications/initialized", {})

        tools_resp = rpc(2, "tools/list", {})
        assert tools_resp is not None
        tools = tools_resp["result"]["tools"]
        assert len(tools) == 48
        live_names = {t["name"] for t in tools}

        # Every MCP tool has a valid JSON object schema and description
        for spec in tools:
            assert spec["description"]
            schema = spec["inputSchema"]
            assert schema["type"] == "object"
            props = schema.get("properties", {})
            assert isinstance(props, dict)
            for req_field in schema.get("required", []):
                assert req_field in props

        # Denylist blocks dangerous and out-of-band-only tool names over MCP
        for idx, forbidden_name in enumerate(
            (
                "shell",
                "exec",
                "approve",
                "nea_approve",
                "self_approve",
                "bypass_approval",
                "issue_approval",
                "grant_approval",
                "field_approve",
                "dump_vault",
            ),
            start=10,
        ):
            blocked_resp = rpc(idx, "tools/call", {"name": forbidden_name, "arguments": {}})
            assert blocked_resp is not None
            assert blocked_resp["error"]["code"] == -32003

        # Read-only discovery and vendor doc queries succeed over stdio
        vdocs_resp = rpc(30, "tools/call", {"name": "nea_list_vendor_docs", "arguments": {}})
        assert vdocs_resp is not None
        assert len(vdocs_resp["result"]["structuredContent"]["vendors"]) == 10

        search_resp = rpc(
            31,
            "tools/call",
            {
                "name": "nea_search_vendor_docs",
                "arguments": {"vendor": "mikrotik", "query": "vlan", "limit": 2},
            },
        )
        assert search_resp is not None
        assert search_resp["result"]["isError"] is False

        # Host Compatibility: single-source Portable Skill verified against live MCP tools/list
        plugin_dir = repo_root / "plugin" / "nea-network"
        assert (plugin_dir / "plugin.json").is_file()
        assert (plugin_dir / "mcp_config.json").is_file()
        assert (plugin_dir / "rules" / "AGENTS.md").is_file()

        skill_path = plugin_dir / "skills" / "network-troubleshooting" / "SKILL.md"
        skill_text = skill_path.read_text(encoding="utf-8")
        frontmatter = yaml.safe_load(skill_text.split("---", 2)[1])
        assert frontmatter["name"] == "network-troubleshooting"
        assert isinstance(frontmatter["description"], str) and frontmatter["description"]
        for step_num in range(1, 8):
            assert f"Bước {step_num}." in skill_text
        assert "Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm:" in skill_text
        for host_only_token in ("update_steps", "ask_question", "invoke_subagent"):
            assert host_only_token not in skill_text
        referenced_tools = set(re.findall(r"\b(nea_[a-z0-9_]+)\b", skill_text))
        assert referenced_tools.issubset(live_names)

        # Fail-closed writes over stdio: boolean-only confirmation and run_backup=False are blocked
        up_resp = rpc(
            40,
            "tools/call",
            {
                "name": "nea_upsert_device",
                "arguments": {
                    "device": {
                        "name": "acc-sw1",
                        "host": "10.30.0.10",
                        "vendor": "cisco",
                        "username": "netops",
                        "vault_key": "acc-key",
                    }
                },
            },
        )
        assert up_resp is not None and up_resp["result"]["isError"] is False

        stage_resp = rpc(
            41,
            "tools/call",
            {
                "name": "nea_stage_config",
                "arguments": {
                    "device_name": "acc-sw1",
                    "commands": ["vlan 30", "name ACCOUNTING"],
                    "description": "Accounting VLAN",
                },
            },
        )
        assert stage_resp is not None
        staged = stage_resp["result"]["structuredContent"]

        # Boolean confirmed_by_human=True without approval_token MUST fail with -32003
        bool_only_resp = rpc(
            42,
            "tools/call",
            {
                "name": "nea_apply_staged_config",
                "arguments": {
                    "change_id": staged["change_id"],
                    "confirm_diff_hash": staged["diff_hash"],
                    "confirmed_by_human": True,
                },
            },
        )
        assert bool_only_resp is not None
        assert bool_only_resp["error"]["code"] == -32003

        # run_backup=False MUST fail over MCP even if fake token fields provided
        no_bkp_resp = rpc(
            43,
            "tools/call",
            {
                "name": "nea_apply_staged_config",
                "arguments": {
                    "change_id": staged["change_id"],
                    "confirm_diff_hash": staged["diff_hash"],
                    "approval_id": "fake-id",
                    "approval_token": "fake-token",
                    "run_backup": False,
                },
            },
        )
        assert no_bkp_resp is not None
        assert no_bkp_resp["error"]["code"] == -32003

        # Wrong token MUST fail with -32003
        bad_tok_resp = rpc(
            44,
            "tools/call",
            {
                "name": "nea_apply_staged_config",
                "arguments": {
                    "change_id": staged["change_id"],
                    "confirm_diff_hash": staged["diff_hash"],
                    "approval_id": "nonexistent-approval-id",
                    "approval_token": "nea-apr-wrong-token",
                    "run_backup": True,
                },
            },
        )
        assert bad_tok_resp is not None
        assert bad_tok_resp["error"]["code"] == -32003

        # Batch plan: dry_run=True allowed read-only, live batch without token blocked (-32003)
        cfg_file = runtime_dir / "acc.cfg"
        cfg_file.write_text("vlan 30\nname ACCOUNTING\n", encoding="utf-8")
        manifest_file = runtime_dir / "manifest.yaml"
        manifest_file.write_text(
            yaml.safe_dump(
                {
                    "name": "Stdio Batch Gate Check",
                    "environment": "lab",
                    "steps": [
                        {
                            "step_id": "acc1",
                            "device_name": "acc-sw1",
                            "config_file": str(cfg_file),
                        }
                    ],
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        b_stage = rpc(
            45,
            "tools/call",
            {"name": "nea_stage_batch_plan", "arguments": {"manifest_path": str(manifest_file)}},
        )
        assert b_stage is not None
        plan_sc = b_stage["result"]["structuredContent"]

        b_dry = rpc(
            46,
            "tools/call",
            {
                "name": "nea_execute_batch_plan",
                "arguments": {
                    "plan_id": plan_sc["plan_id"],
                    "confirm_plan_hash": plan_sc["plan_hash"],
                    "confirmed_by_human": False,
                    "dry_run": True,
                },
            },
        )
        assert b_dry is not None and b_dry["result"]["structuredContent"]["dry_run_count"] == 1

        b_live_blocked = rpc(
            47,
            "tools/call",
            {
                "name": "nea_execute_batch_plan",
                "arguments": {
                    "plan_id": plan_sc["plan_id"],
                    "confirm_plan_hash": plan_sc["plan_hash"],
                    "confirmed_by_human": True,
                    "dry_run": False,
                },
            },
        )
        assert b_live_blocked is not None
        assert b_live_blocked["error"]["code"] == -32003
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=10)


def _make_proof(content_hash: str) -> OperatorConfirmationProof:
    code = "123456"
    return OperatorConfirmationProof(
        challenge_code=code,
        confirmation_phrase=format_approval_challenge_phrase(content_hash, code),
        tty_verified=True,
        pin_verified=False,
        verification_strength="interactive_tty_challenge",
    )


def _echo_challenge(prompt: str) -> str:
    m = re.search(r"'(APPROVE [A-Za-z0-9]+ [A-F0-9]+)'", prompt)
    assert m is not None
    return m.group(1)


def test_v301_out_of_band_approval_lifecycle_expiry_replay_tamper_and_timeout_audit(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
    capsys: Any,
) -> None:
    fail_hosts: set[str] = set()
    timeout_push_hosts: set[str] = set()
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    container.field_ops._transport_factory = lambda cfg: _HostMockTransport(
        cfg,
        fail_hosts=fail_hosts,
        timeout_on_push_hosts=timeout_push_hosts,
    )
    try:
        for name, host, key in (
            ("core-sw", "10.40.0.1", "core-k"),
            ("floor2-sw", "10.40.0.12", "f2-k"),
            ("floor3-sw", "10.40.0.13", "f3-k"),
        ):
            container.field_ops.upsert_device(
                FieldDeviceRecord(
                    name=name,
                    host=host,
                    vendor="cisco",
                    username="netops",
                    vault_key=key,
                )
            )
            container.vault_service.store_credential(
                CredentialStoreRequest(
                    vault_key=key,
                    scope="ssh",
                    secret_value=SecretStr("VaultPass!99"),
                    username_hint="netops",
                )
            )

        mcp = NEAMCPServer(container)

        # 1. Stage HIGH-risk management VLAN change -> requires --ack-lockout and human approver
        high_staged = container.field_ops.stage_config(
            "core-sw",
            commands=["interface Vlan1", "ip address 10.40.0.2 255.255.255.0"],
            verify_commands=["show ip interface brief"],
            management_vlan=1,
            description="High-risk mgmt interface update",
        )
        assert high_staged.anti_lockout.risk_level in {"HIGH", "CRITICAL"}

        with pytest.raises(ValidationError):
            container.field_ops.issue_approval(
                target_kind="staged_change",
                target_id=high_staged.change_id,
                expected_hash=high_staged.diff_hash,
                approver="llm",
                acknowledge_lockout_risk=True,
                confirmation_proof=_make_proof(high_staged.diff_hash),
            )
        with pytest.raises(ValidationError):
            container.field_ops.issue_approval(
                target_kind="staged_change",
                target_id=high_staged.change_id,
                expected_hash=high_staged.diff_hash,
                approver="tai.nguyen",
                acknowledge_lockout_risk=False,
                confirmation_proof=_make_proof(high_staged.diff_hash),
            )

        # Out-of-band approval issued cleanly via `nea approve` CLI on interactive TTY
        _ = capsys.readouterr()
        exit_code = cli_main(
            [
                "--runtime-dir",
                str(tmp_runtime_settings.runtime_dir),
                "approve",
                "--change",
                high_staged.change_id,
                "--hash",
                high_staged.diff_hash,
                "--approver",
                "tai.nguyen",
                "--ack-lockout",
                "--json",
            ],
            input_fn=_echo_challenge,
            is_tty_fn=lambda: True,
            env={},
        )
        assert exit_code == 0
        cli_apr = json.loads(capsys.readouterr().out)
        raw_token = cli_apr["approval_token"]
        approval_id = cli_apr["approval_id"]

        # Token plaintext MUST never be saved to approval file on disk
        apr_file = tmp_runtime_settings.runtime_dir / "field_approvals" / f"{approval_id}.json"
        assert apr_file.is_file()
        assert raw_token not in apr_file.read_text(encoding="utf-8")

        # 2. Tampering with staged commands after approval invalidates token (-32003)
        staged_file = (
            tmp_runtime_settings.runtime_dir / "staged_changes" / f"{high_staged.change_id}.json"
        )
        orig_staged_raw = staged_file.read_text(encoding="utf-8")
        tampered_obj = StagedChangeRecord.model_validate_json(orig_staged_raw).model_copy(
            update={"commands": ["interface Vlan1", "shutdown"]}
        )
        staged_file.write_text(tampered_obj.model_dump_json(indent=2), encoding="utf-8")
        tamper_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": high_staged.change_id,
                        "confirm_diff_hash": high_staged.diff_hash,
                        "approval_id": approval_id,
                        "approval_token": raw_token,
                    },
                },
            }
        )
        assert tamper_resp is not None and tamper_resp["error"]["code"] == -32003
        staged_file.write_text(orig_staged_raw, encoding="utf-8")

        # 3. Expired approval token fails with -32003 and flips status to 'expired'
        rec_expired = FieldApprovalRecord.model_validate_json(apr_file.read_text(encoding="utf-8"))
        apr_file.write_text(
            rec_expired.model_copy(
                update={"expires_at": datetime.now(UTC) - timedelta(minutes=1)}
            ).model_dump_json(indent=2),
            encoding="utf-8",
        )
        exp_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": high_staged.change_id,
                        "confirm_diff_hash": high_staged.diff_hash,
                        "approval_id": approval_id,
                        "approval_token": raw_token,
                    },
                },
            }
        )
        assert exp_resp is not None and exp_resp["error"]["code"] == -32003
        assert (
            FieldApprovalRecord.model_validate_json(apr_file.read_text(encoding="utf-8")).status
            == "expired"
        )

        # 4. Issue fresh token -> apply succeeds once, token redacted everywhere, replay blocked
        fresh = container.field_ops.issue_approval(
            target_kind="staged_change",
            target_id=high_staged.change_id,
            expected_hash=high_staged.diff_hash,
            approver="tai.nguyen",
            acknowledge_lockout_risk=True,
            confirmation_proof=_make_proof(high_staged.diff_hash),
        )
        ok_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": high_staged.change_id,
                        "confirm_diff_hash": high_staged.diff_hash,
                        "approval_id": fresh.record.approval_id,
                        "approval_token": fresh.approval_token,
                        "enable_safety_timer": True,
                    },
                },
            }
        )
        assert ok_resp is not None
        assert ok_resp["result"]["structuredContent"]["status"] == "applied"
        assert fresh.approval_token not in json.dumps(ok_resp)

        # Replay fails (-32003) on another staged change or even same change
        replay_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": high_staged.change_id,
                        "confirm_diff_hash": high_staged.diff_hash,
                        "approval_id": fresh.record.approval_id,
                        "approval_token": fresh.approval_token,
                    },
                },
            }
        )
        assert replay_resp is not None and replay_resp["error"]["code"] == -32003

        # 5. Simulated timeout during config_push: token is still single-use and failure audited
        fail_staged = container.field_ops.stage_config(
            "floor2-sw",
            commands=["vlan 25", "name VOICE"],
            description="Timeout check",
        )
        fail_apr = container.field_ops.issue_approval(
            target_kind="staged_change",
            target_id=fail_staged.change_id,
            expected_hash=fail_staged.diff_hash,
            approver="tai.nguyen",
            confirmation_proof=_make_proof(fail_staged.diff_hash),
        )
        timeout_push_hosts.add("10.40.0.12")
        timeout_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 104,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": fail_staged.change_id,
                        "confirm_diff_hash": fail_staged.diff_hash,
                        "approval_id": fail_apr.record.approval_id,
                        "approval_token": fail_apr.approval_token,
                    },
                },
            }
        )
        assert timeout_resp is not None and timeout_resp["error"]["code"] == -32000
        failed_staged_file = (
            tmp_runtime_settings.runtime_dir / "staged_changes" / f"{fail_staged.change_id}.json"
        )
        assert (
            StagedChangeRecord.model_validate_json(
                failed_staged_file.read_text(encoding="utf-8")
            ).status
            == "failed"
        )
        # Token cannot be replayed after partial/timeout failure
        timeout_push_hosts.clear()
        replay_after_fail = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 105,
                "method": "tools/call",
                "params": {
                    "name": "nea_apply_staged_config",
                    "arguments": {
                        "change_id": fail_staged.change_id,
                        "confirm_diff_hash": fail_staged.diff_hash,
                        "approval_id": fail_apr.record.approval_id,
                        "approval_token": fail_apr.approval_token,
                    },
                },
            }
        )
        assert replay_after_fail is not None and replay_after_fail["error"]["code"] == -32003

        # 6. Batch plan partial failure with valid out-of-band token + audit verification
        b_dir = tmp_path / "batch_v301"
        b_dir.mkdir(parents=True, exist_ok=True)
        for fn in ("f3.cfg", "f2.cfg", "core.cfg"):
            (b_dir / fn).write_text("vlan 25\nname VOICE\n", encoding="utf-8")
        m_file = b_dir / "manifest.yaml"
        m_file.write_text(
            yaml.safe_dump(
                {
                    "name": "V301 DAG Partial Failure",
                    "environment": "lab",
                    "steps": [
                        {"step_id": "floor3", "device_name": "floor3-sw", "config_file": "f3.cfg"},
                        {"step_id": "floor2", "device_name": "floor2-sw", "config_file": "f2.cfg"},
                        {
                            "step_id": "core",
                            "device_name": "core-sw",
                            "config_file": "core.cfg",
                            "depends_on": ["floor2", "floor3"],
                        },
                    ],
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        plan = container.field_ops.stage_batch_plan(m_file)
        plan_apr = container.field_ops.issue_approval(
            target_kind="batch_plan",
            target_id=plan.plan_id,
            expected_hash=plan.plan_hash,
            approver="tai.nguyen",
            confirmation_proof=_make_proof(plan.plan_hash),
        )
        fail_hosts.add("10.40.0.12")
        batch_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 106,
                "method": "tools/call",
                "params": {
                    "name": "nea_execute_batch_plan",
                    "arguments": {
                        "plan_id": plan.plan_id,
                        "confirm_plan_hash": plan.plan_hash,
                        "approval_id": plan_apr.record.approval_id,
                        "approval_token": plan_apr.approval_token,
                        "dry_run": False,
                    },
                },
            }
        )
        assert batch_resp is not None
        sc = batch_resp["result"]["structuredContent"]
        by_step = {r["step_id"]: r for r in sc["results"]}
        assert by_step["floor3"]["status"] == "PASS"
        assert by_step["floor2"]["status"] == "FAIL"
        assert by_step["core"]["status"] == "BLOCKED"

        # Audit log records full lifecycle and never exposes raw approval tokens
        with session_scope(container.session_factory) as session:
            rows = list(
                session.scalars(select(AuditLogModel).order_by(AuditLogModel.created_at.asc())).all()
            )
        actions = [row.action for row in rows]
        for expected_action in (
            "field.approval.issued",
            "field.approval.denied",
            "field.approval.consumed",
            "field.config.applied",
            "field.config.failed",
            "field.batch.executed",
        ):
            assert expected_action in actions
        failed_row = next(row for row in rows if row.action == "field.config.failed")
        failed_details = json.loads(failed_row.details_json)
        assert failed_details["stage_reached"] == "config_push"
        assert failed_details["error_type"] == "TimeoutError"
        assert failed_details["backup_sha256"]
        audit_blob = "\n".join(row.details_json for row in rows)
        assert raw_token not in audit_blob
        assert fresh.approval_token not in audit_blob
        assert fail_apr.approval_token not in audit_blob
        assert plan_apr.approval_token not in audit_blob
    finally:
        container.shutdown()

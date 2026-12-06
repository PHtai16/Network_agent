"""Integration tests for V2.5 Offline Field CLI (`nea`) subcommands."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from apps.api.cli import main as cli_main
from security.credentials.vault import InMemoryCredentialBackend
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    DeviceTransport,
    TransportType,
)


class _CliMockTransport(DeviceTransport):
    def __init__(self, config: ConnectionConfig, *, fail_hosts: set[str] | None = None) -> None:
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._fail_hosts = fail_hosts or set()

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
            raise TimeoutError(f"Host unreachable: {self.config.host}")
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
            out = "Cisco IOS XE Software, Version 17.9.4a\nSW-CLI# "
        elif "show running-config" in cmd:
            out = "hostname SW-CLI\nenable secret CliLeakSecret!99\nvlan 10\n"
        elif "cdp neighbors" in cmd:
            out = "Device ID: ACCESS-1\nIP address: 10.30.0.11\n"
        elif "err-disabled" in cmd:
            out = "Gi1/0/3 CAM err-disabled 20 bpduguard"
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
        return [
            CommandResult(
                command=c,
                output="OK",
                success=True,
                exit_code=0,
                transport_type=self.config.transport_type,
            )
            for c in commands
        ]


def test_offline_cli_check_devices_triage_backup_bootstrap_deploy_and_docs(
    tmp_path: Path,
    capsys: object,
) -> None:
    rt = tmp_path / "cli_v2_rt"
    vault = InMemoryCredentialBackend()
    factory = lambda cfg: _CliMockTransport(cfg)  # noqa: E731

    # 1. --check JSON reports installed real transport libs & handbooks
    assert cli_main(["--runtime-dir", str(rt), "--check"]) == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    chk = json.loads(captured.out.strip().splitlines()[-1])
    assert chk["status"] == "ok"
    assert chk["vendor_doc_packs"] == 10
    assert chk["field_handbooks"] == 11
    assert chk["libraries"]["netmiko"] is not None
    assert chk["libraries"]["paramiko"] is not None
    assert chk["libraries"]["ncclient"] is not None
    assert chk["libraries"]["rich"] is not None

    # 2. ports + devices add / list / set-password
    assert cli_main(["--runtime-dir", str(rt), "ports", "--json"]) == 0
    assert (
        cli_main(
            [
                "--runtime-dir",
                str(rt),
                "devices",
                "add",
                "--name",
                "floor1-sw",
                "--vendor",
                "cisco",
                "--host",
                "10.30.0.10",
                "--floor",
                "F1",
                "--username",
                "netops",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "--runtime-dir",
                str(rt),
                "devices",
                "set-password",
                "--name",
                "floor1-sw",
            ],
            credential_backend=vault,
            password_fn=lambda _prompt: "CliVaultPass!77",
        )
        == 0
    )
    _ = capsys.readouterr()  # type: ignore[attr-defined]
    assert cli_main(["--runtime-dir", str(rt), "devices", "list", "--json"]) == 0
    devs_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert devs_out[0]["vault_key"] == "field-floor1-sw-ssh"
    assert "CliVaultPass!77" not in (rt / "devices.yaml").read_text(encoding="utf-8")

    # 3. triage + backup --diff-latest
    assert (
        cli_main(
            ["--runtime-dir", str(rt), "triage", "--device", "floor1-sw", "--json"],
            transport_factory=factory,
            credential_backend=vault,
        )
        == 0
    )
    triage_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert triage_out["detected_vendor"] == "cisco"
    assert "10.30.0.11" in triage_out["neighbor_ips"]

    assert (
        cli_main(
            ["--runtime-dir", str(rt), "backup", "--device", "floor1-sw", "--json"],
            transport_factory=factory,
            credential_backend=vault,
        )
        == 0
    )
    assert (
        cli_main(
            [
                "--runtime-dir",
                str(rt),
                "backup",
                "--device",
                "floor1-sw",
                "--diff-latest",
                "--json",
            ],
            transport_factory=factory,
            credential_backend=vault,
        )
        == 0
    )
    _ = capsys.readouterr()  # type: ignore[attr-defined]

    # 4. bootstrap --dry-run & deploy --dry-run / --yes
    boot_cfg = tmp_path / "boot.cfg"
    boot_cfg.write_text("hostname FLOOR1-SW\nvlan 20\n name CAM\n", encoding="utf-8")
    assert (
        cli_main(
            [
                "--runtime-dir",
                str(rt),
                "bootstrap",
                "--com",
                "COM4",
                "--file",
                str(boot_cfg),
                "--vendor",
                "cisco",
                "--dry-run",
            ]
        )
        == 0
    )

    plan_dir = tmp_path / "cli_plan"
    plan_dir.mkdir(parents=True, exist_ok=True)
    (plan_dir / "sw1.cfg").write_text("vlan 20\nname CAMERA\n", encoding="utf-8")
    manifest = plan_dir / "manifest.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "name": "CLI Offline Deploy",
                "environment": "lab",
                "steps": [
                    {
                        "step_id": "s1",
                        "device_name": "floor1-sw",
                        "config_file": "sw1.cfg",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    _ = capsys.readouterr()  # type: ignore[attr-defined]
    assert (
        cli_main(
            ["--runtime-dir", str(rt), "deploy", "--plan", str(manifest), "--dry-run", "--json"],
            transport_factory=factory,
            credential_backend=vault,
        )
        == 0
    )
    dry_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert dry_out["dry_run_count"] == 1

    assert (
        cli_main(
            ["--runtime-dir", str(rt), "deploy", "--plan", str(manifest), "--yes", "--json"],
            transport_factory=factory,
            credential_backend=vault,
        )
        == 1
    )

    def _echo_deploy_challenge(prompt: str) -> str:
        import re

        m = re.search(r"'(APPROVE [A-Za-z0-9]+ [A-F0-9]+)'", prompt)
        assert m is not None
        return m.group(1)

    _ = capsys.readouterr()  # type: ignore[attr-defined]
    assert (
        cli_main(
            ["--runtime-dir", str(rt), "deploy", "--plan", str(manifest), "--json"],
            transport_factory=factory,
            credential_backend=vault,
            input_fn=_echo_deploy_challenge,
            is_tty_fn=lambda: True,
            env={},
        )
        == 0
    )
    exec_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert exec_out["passed_count"] == 1

    # 5. docs search offline
    assert (
        cli_main(["--runtime-dir", str(rt), "docs", "search", "power inline", "--json"]) == 0
    )
    docs_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert any("power inline" in h["snippet"].lower() for h in docs_out)

"""Unit and mock tests for V2.2 field transports: Guard, Serial, SSH Jump & Inventory."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError as PydanticValidationError

from core.exceptions import AuthorizationError, ValidationError
from network.inventory.field_inventory import FieldDeviceInventory, FieldDeviceRecord
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor
from transports.base import (
    ConnectionConfig,
    TransportType,
    default_baud_rate_for_vendor,
    default_ssh_port_for_vendor,
)
from transports.guards import ReadOnlyCommandGuard
from transports.jump import SshJumpExecutor, SshJumpRequest
from transports.serial.connector import (
    SerialTransport,
    detect_vendor_from_text,
    strip_ansi_sequences,
)
from transports.session_manager.manager import ConnectionSessionManager
from transports.ssh.connector import NetmikoSshBackend, resolve_netmiko_device_type


class _PagedSerialBackend:
    def __init__(self) -> None:
        self._open = False
        self.writes: list[bytes] = []
        self._chunks: deque[bytes] = deque()

    def open(self, port: str, baud_rate: int, timeout_seconds: float) -> None:
        _ = (port, baud_rate, timeout_seconds)
        self._open = True

    def close(self) -> None:
        self._open = False

    def is_open(self) -> bool:
        return self._open

    def write(self, data: bytes) -> None:
        self.writes.append(data)
        text = data.decode("utf-8", errors="ignore").strip()
        if text == "terminal length 0":
            self._chunks.append(b"\r\nCORE-SW#")
        elif text == "show vlan brief":
            self._chunks.append(b"\x1b[32mVLAN 10 DATA\x1b[0m\r\n --More-- ")
        elif data == b" ":
            self._chunks.append(b"\r\nVLAN 20 CAM\r\nCORE-SW#")
        elif text == "show version":
            self._chunks.append(b"Cisco IOS XE Software, Version 17.9.4a\r\nCORE-SW#")

    def read_available(self) -> bytes:
        if self._chunks:
            return self._chunks.popleft()
        return b""


class _FakeJumpChannel:
    def __init__(self, *, reject_auth: bool = False) -> None:
        self.sent_lines: list[str] = []
        self.raw_writes: list[str] = []
        self._screens: deque[str] = deque()
        self._reject_auth = reject_auth
        self._jumped = False

    def write_line(self, line: str) -> None:
        self.sent_lines.append(line)
        if line.startswith("ssh "):
            self._screens.append("Continue connecting (yes/no)? ")
        elif line == "yes":
            self._screens.append("Password: ")
        elif self._jumped and line == "exit":
            self._jumped = False
            self._screens.append("CORE-SW#")
        elif line.startswith("show "):
            self._screens.append("Gi0/1 connected 10 full\r\nFLOOR2-SW#")
        elif line != "yes":
            # Either password or failed auth
            if self._reject_auth:
                self._screens.append("% Authentication failed.")
            else:
                self._jumped = True
                self._screens.append("FLOOR2-SW#")

    def write_raw(self, data: str) -> None:
        self.raw_writes.append(data)
        if "\x03" in data:
            self._jumped = False
            self._screens.append("CORE-SW#")

    def read_until(self, timeout_seconds: float) -> str:
        _ = timeout_seconds
        if self._screens:
            return self._screens.popleft()
        return "CORE-SW#"


def test_read_only_command_guard_allows_safe_and_blocks_mutating_commands() -> None:
    guard = ReadOnlyCommandGuard()

    safe_cases = [
        ("show ip interface brief", "cisco"),
        ("terminal length 0", "cisco"),
        ("display vlan", "huawei"),
        ("get system status", "fortinet"),
        ("diagnose netlink interface list", "fortinet"),
        ("set cli screen-length 0", "juniper"),
        ("/ip/address/print", "mikrotik"),
        ("/interface bridge vlan print", "mikrotik"),
        ("/export", "mikrotik"),
        ("/tool/ping 1.1.1.1 count=2", "auto"),
    ]
    for cmd, vend in safe_cases:
        res = guard.evaluate(cmd, vendor=vend)
        assert res.allowed is True, f"Expected allow for {cmd} ({vend}): {res.reason}"

    blocked_cases = [
        ("conf t", "cisco"),
        ("configure terminal", "cisco"),
        ("write memory", "cisco"),
        ("reload in 5", "cisco"),
        ("set system root-authentication", "juniper"),
        ("commit", "juniper"),
        ("system-view", "huawei"),
        ("save", "huawei"),
        ("execute reboot", "fortinet"),
        ("fnsysctl ls", "fortinet"),
        ("/ip/address/add address=1.2.3.4/24 interface=ether1", "mikrotik"),
        ("/interface/bridge/set bridge vlan-filtering=yes", "mikrotik"),
        ("/export show-sensitive", "mikrotik"),
        ("/export file=leak.rsc", "mikrotik"),
        ("show version; reload", "cisco"),
        ("show version\nconf t", "cisco"),
        ("bash", "auto"),
        ("/ip/address/print", "cisco"),
    ]
    for cmd, vend in blocked_cases:
        res = guard.evaluate(cmd, vendor=vend)
        assert res.allowed is False, f"Expected block for {cmd} ({vend})"


def test_serial_paging_ansi_strip_and_vendor_detection() -> None:
    backend = _PagedSerialBackend()
    cfg = ConnectionConfig(transport_type=TransportType.SERIAL, serial_port="COM4", baud_rate=9600)
    transport = SerialTransport(cfg, backend=backend, sleep_fn=lambda _s: None)
    transport.connect()
    try:
        paging_res = transport.disable_paging("cisco")
        assert len(paging_res) == 1
        vlan_res = transport.send_command("show vlan brief")
        assert b" " in backend.writes
        assert "VLAN 10 DATA" in vlan_res.output
        assert "VLAN 20 CAM" in vlan_res.output
        assert "\x1b[" not in vlan_res.output

        ver_res = transport.send_command("show version")
        assert "IOS XE" in ver_res.output
        assert transport.detected_vendor == "cisco"
    finally:
        transport.disconnect()

    assert strip_ansi_sequences("\x1b[31mERR\x1b[0m\r\n") == "ERR\n"
    assert detect_vendor_from_text("[admin@EdgeRouter] >") == "mikrotik"
    assert detect_vendor_from_text("FortiGate-100F v7.2") == "fortinet"
    assert detect_vendor_from_text("<HUAWEI> display version") == "huawei"
    assert resolve_netmiko_device_type("nxos") == "cisco_nxos"
    assert resolve_netmiko_device_type("mikrotik") == "mikrotik_routeros"


def test_ssh_jump_executor_handles_success_auth_failure_and_redaction(
    tmp_path: Path,
) -> None:
    redactor = SecretRedactor()
    executor = SshJumpExecutor(redactor=redactor)

    with pytest.raises(AuthorizationError):
        executor.execute_jump(
            _FakeJumpChannel(),
            SshJumpRequest(
                target_host="10.10.0.2",
                username="netadmin",
                commands=["conf t"],
            ),
            secret="SecretJump#99",
        )

    ok_channel = _FakeJumpChannel(reject_auth=False)
    ok_res = executor.execute_jump(
        ok_channel,
        SshJumpRequest(
            target_host="10.10.0.2",
            username="netadmin",
            parent_vendor="cisco",
            target_vendor="cisco",
            commands=["show interfaces status"],
        ),
        secret="SecretJump#99",
    )
    assert ok_res.connected is True
    assert ok_res.returned_to_parent_prompt is True
    assert ok_res.command_results[0].output.startswith("Gi0/1 connected")
    assert ok_channel.sent_lines[-1] == "exit"

    fail_channel = _FakeJumpChannel(reject_auth=True)
    fail_res = executor.execute_jump(
        fail_channel,
        SshJumpRequest(
            target_host="10.10.0.3",
            username="netadmin",
            commands=["show version"],
        ),
        secret="WrongJumpPass#77",
    )
    assert fail_res.connected is False
    assert fail_res.returned_to_parent_prompt is True
    assert fail_res.error is not None
    assert "WrongJumpPass#77" not in fail_res.error

    # SessionManager.execute_read_only enforces guard cleanly
    mgr = ConnectionSessionManager(transcripts_dir=tmp_path / "tr", redactor=redactor)
    session = mgr.open_session(
        device_id="dev-serial-1",
        config=ConnectionConfig(transport_type=TransportType.SERIAL, serial_port="COM4"),
        transport=SerialTransport(
            ConnectionConfig(transport_type=TransportType.SERIAL, serial_port="COM4"),
            backend=_PagedSerialBackend(),
            sleep_fn=lambda _s: None,
        ),
    )
    try:
        assert mgr.execute_read_only(session.session_id, "show version", vendor="cisco").success
        with pytest.raises(AuthorizationError):
            mgr.execute_read_only(session.session_id, "reload", vendor="cisco")
    finally:
        mgr.close_session(session.session_id)


def test_field_device_inventory_crud_and_secret_rejection(tmp_path: Path) -> None:
    inv_path = tmp_path / "devices.yaml"
    inventory = FieldDeviceInventory(inv_path)

    with pytest.raises(PydanticValidationError):
        FieldDeviceRecord.model_validate(
            {"name": "bad-dev", "host": "10.0.0.1", "password": "plaintext_leak"}
        )

    with pytest.raises(ValidationError):
        inventory.upsert_device(FieldDeviceRecord(name="no-endpoint", vendor="cisco"))

    inventory.upsert_device(
        FieldDeviceRecord(
            name="core-sw1",
            host="10.20.0.1",
            com_port="COM3",
            vendor="cisco",
            role="core",
            floor="F1",
            username="netops",
            vault_key="core-ssh-pw",
        )
    )
    assert len(inventory.list_devices(floor="f1", vendor="cisco")) == 1
    assert "vault_key: core-ssh-pw" in inv_path.read_text(encoding="utf-8")

    ssh_cfg = inventory.to_connection_config("core-sw1")
    assert ssh_cfg.transport_type == TransportType.SSH
    assert ssh_cfg.credential_id == "core-ssh-pw"

    ser_cfg = inventory.to_connection_config("core-sw1", prefer_serial=True)
    assert ser_cfg.transport_type == TransportType.SERIAL
    assert ser_cfg.serial_port == "COM3"

    assert REDACTED_TOKEN  # referenced cleanly
    assert inventory.remove_device("core-sw1") is True
    assert inventory.list_devices() == []


def test_readonly_help_probe_vendor_baud_port_and_legacy_ssh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard = ReadOnlyCommandGuard()
    for vendor, safe_help in (
        ("cisco", "?"),
        ("cisco", "show ?"),
        ("cisco", "show ip interface ?"),
        ("h3c", "display link-aggregation ?"),
        ("huawei", "display ?"),
        ("fortinet", "diagnose sys ?"),
        ("peplink", "get ?"),
        ("peplink", "support ?"),
        ("mikrotik", "/interface/bridge ?"),
    ):
        assert guard.evaluate(safe_help, vendor=vendor).allowed is True

    for vendor, unsafe_help in (
        ("cisco", "reload ?"),
        ("cisco", "write erase ?"),
        ("cisco", "configure terminal ?"),
        ("cisco", "show version; reload ?"),
        ("h3c", "undo interface ?"),
        ("peplink", "system reboot ?"),
        ("peplink", "system clionly ?"),
        ("peplink", "support cellular-mdreset ?"),
        ("mikrotik", "/system/reboot ?"),
        ("mikrotik", "/interface/bridge/set ?"),
    ):
        assert guard.evaluate(unsafe_help, vendor=vendor).allowed is False

    # Default baud rate & SSH port mapping
    assert default_baud_rate_for_vendor("mikrotik") == 115200
    assert default_baud_rate_for_vendor("mikrotik", os_family="CHR") == 9600
    assert default_baud_rate_for_vendor("aruba") == 115200
    assert default_baud_rate_for_vendor("aruba-s") == 9600
    assert default_baud_rate_for_vendor("tp-link") == 38400
    assert default_baud_rate_for_vendor("cisco") == 9600
    assert default_ssh_port_for_vendor("peplink") == 8822
    assert default_ssh_port_for_vendor("cisco") == 22

    mt_rec = FieldDeviceRecord(name="mt-edge", host="10.0.0.2", vendor="mikrotik")
    assert mt_rec.baudrate == 115200
    assert mt_rec.port == 22
    custom_rec = FieldDeviceRecord(
        name="mt-custom", host="10.0.0.3", vendor="mikrotik", baudrate=57600
    )
    assert custom_rec.baudrate == 57600
    pep_rec = FieldDeviceRecord(
        name="pep-br1", host="10.0.0.4", vendor="peplink", allow_legacy_ssh=True
    )
    assert pep_rec.port == 8822
    assert pep_rec.allow_legacy_ssh is True

    # Expanded Netmiko device_type mappings
    assert resolve_netmiko_device_type("h3c") == "hp_comware"
    assert resolve_netmiko_device_type("comware-v7") == "hp_comware"
    assert resolve_netmiko_device_type("cisco-asa") == "cisco_asa"
    assert resolve_netmiko_device_type("cisco-s300") == "cisco_s300"
    assert resolve_netmiko_device_type("hp-procurve") == "hp_procurve"
    assert resolve_netmiko_device_type("peplink") == "generic"

    # Opt-in legacy SSH passes disabled_algorithms only when allow_legacy_ssh=True
    captured_calls: list[dict[str, object]] = []

    class _FakeNetmikoModule:
        NetmikoAuthenticationException = RuntimeError
        NetmikoTimeoutException = TimeoutError

        @staticmethod
        def ConnectHandler(**kwargs: object) -> object:
            captured_calls.append(kwargs)
            return object()

    import importlib

    monkeypatch.setattr(importlib, "import_module", lambda name: _FakeNetmikoModule)
    backend = NetmikoSshBackend()
    probe_secret = f"probe-{tmp_path.name}"
    backend.connect(
        host="10.0.0.10",
        port=22,
        username="netops",
        secret=probe_secret,
        enable_secret=None,
        device_type="cisco",
        timeout_seconds=5.0,
        allow_legacy_ssh=False,
    )
    assert "disabled_algorithms" not in captured_calls[0]

    import transports.ssh.connector as ssh_conn

    warn_msgs: list[str] = []
    orig_warn = ssh_conn.logger.warning

    def _capture_warn(msg: object, *args: Any, **kwargs: Any) -> None:
        warn_msgs.append(str(msg))
        orig_warn(msg, *args, **kwargs)

    monkeypatch.setattr(ssh_conn.logger, "warning", _capture_warn)
    backend.connect(
        host="10.0.0.11",
        port=22,
        username="netops",
        secret=probe_secret,
        enable_secret=None,
        device_type="cisco-asa",
        timeout_seconds=5.0,
        allow_legacy_ssh=True,
    )
    assert captured_calls[1]["device_type"] == "cisco_asa"
    assert captured_calls[1]["disabled_algorithms"] == {
        "pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]
    }
    assert any("Opt-in legacy SSH" in m for m in warn_msgs)
    _ = tmp_path

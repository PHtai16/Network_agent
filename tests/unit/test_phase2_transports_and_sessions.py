"""Phase 2 tests: transport connectors, COM detection, session locking, and redaction."""

from __future__ import annotations

import json
import uuid
from collections import deque
from pathlib import Path

import httpx
from pydantic import SecretStr

from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthenticationError,
    ConflictError,
    ConnectionError,
    TimeoutError,
    ValidationError,
)
from database.models.entities import (
    ApprovalModel,
    DeviceModel,
    DeviceSessionModel,
    ProjectModel,
    WorkflowModel,
)
from database.session import session_scope
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor
from transports.base import ConnectionConfig, ConnectionState, RetryPolicy, TransportType
from transports.netconf.connector import NetconfTransport
from transports.restconf.connector import RestconfTransport
from transports.serial.connector import SerialTransport, detect_windows_com_ports
from transports.session_manager.manager import ConnectionSessionManager
from transports.ssh.connector import SshTransport
from transports.vendor_api.connector import VendorApiTransport


class FakeSerialBackend:
    """Scripted byte-stream serial backend for unit testing."""

    def __init__(self, responses: list[bytes], *, fail_first_open: int = 0) -> None:
        self._open = False
        self._responses: deque[bytes] = deque(responses)
        self._fail_first_open = fail_first_open
        self.written: list[bytes] = []
        self.opened_baud_rates: list[int] = []

    def open(self, port: str, baud_rate: int, timeout_seconds: float) -> None:
        del port, timeout_seconds
        if self._fail_first_open > 0:
            self._fail_first_open -= 1
            raise ConnectionError("Port transiently unavailable")
        self._open = True
        self.opened_baud_rates.append(baud_rate)

    def close(self) -> None:
        self._open = False

    def is_open(self) -> bool:
        return self._open

    def write(self, data: bytes) -> None:
        self.written.append(data)

    def read_available(self) -> bytes:
        if self._responses:
            return self._responses.popleft()
        return b""


class FakeSshBackend:
    """Scripted SSH backend verifying retry and auth behavior."""

    def __init__(
        self,
        *,
        fail_transient_count: int = 0,
        fail_auth: bool = False,
        command_outputs: dict[str, str] | None = None,
    ) -> None:
        self._connected = False
        self.connect_attempts = 0
        self._fail_transient_count = fail_transient_count
        self._fail_auth = fail_auth
        self._outputs = command_outputs or {"show version": "Cisco IOS XE 17.9"}

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        enable_secret: str | None,
        device_type: str,
        timeout_seconds: float,
    ) -> None:
        del host, port, username, secret, enable_secret, device_type, timeout_seconds
        self.connect_attempts += 1
        if self._fail_auth:
            raise AuthenticationError("Bad SSH credentials")
        if self._fail_transient_count > 0:
            self._fail_transient_count -= 1
            raise ConnectionError("TCP reset during SSH handshake")
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        del timeout_seconds
        return self._outputs.get(command, f"ok:{command}")

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        del timeout_seconds
        return "\n".join(f"configured:{cmd}" for cmd in commands)


class FakeNetconfBackend:
    """In-memory NETCONF RPC backend."""

    def __init__(self) -> None:
        self._connected = False
        self.edits: list[tuple[str, str]] = []

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        timeout_seconds: float,
        hostkey_verify: bool,
    ) -> None:
        del host, port, username, secret, timeout_seconds, hostkey_verify
        self._connected = True

    def close(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def get_config(self, source: str = "running", filter_xml: str | None = None) -> str:
        return f"<data source='{source}' filter='{filter_xml or 'all'}'/>"

    def edit_config(self, target: str, config_xml: str) -> str:
        self.edits.append((target, config_xml))
        return "<rpc-reply><ok/></rpc-reply>"


def test_detect_windows_com_ports_identifies_busy_and_putty() -> None:
    ports = detect_windows_com_ports(
        port_lister=lambda: [
            ("COM4", "Prolific USB-to-Serial", "USB\\VID_067B", "Prolific"),
            ("COM3", "USB Serial Port", "USB\\VID_0403", "FTDI"),
        ],
        port_probe=lambda dev: (True, "Access is denied") if dev == "COM3" else (False, None),
        process_lister=lambda: ["explorer.exe", "putty.exe"],
    )
    assert [p.device for p in ports] == ["COM3", "COM4"]
    assert ports[0].is_busy is True
    assert ports[0].blocking_process == "PuTTY"
    assert ports[0].busy_reason is not None and "PuTTY" in ports[0].busy_reason
    assert ports[1].is_busy is False


def test_serial_transport_login_command_baud_and_auth_fail() -> None:
    backend = FakeSerialBackend(
        [
            b"Username:",
            b"Password:",
            b"Router>",
            b"Password:",
            b"Router#",
            b"Cisco IOS Software\nRouter#",
            b"Router#",
        ],
        fail_first_open=1,
    )
    cfg = ConnectionConfig(
        transport_type=TransportType.SERIAL,
        serial_port="com3",
        baud_rate=9600,
        username="admin",
        timeout_seconds=1.0,
        retry_policy=RetryPolicy(max_attempts=2, initial_delay_seconds=0.0),
    )
    transport = SerialTransport(cfg, backend=backend, sleep_fn=lambda _: None)
    transport.connect(secret="ConsolePass!1", enable_secret="EnablePass!2")
    assert transport.is_connected() is True
    res = transport.send_command("show version")
    assert "Cisco IOS" in res.output
    transport.reconfigure_baud_rate(115200)
    assert backend.opened_baud_rates == [9600, 115200]
    transport.disconnect()
    assert transport.state == ConnectionState.DISCONNECTED

    bad_backend = FakeSerialBackend([b"Username:", b"Password:", b"% Authentication failed"])
    bad_transport = SerialTransport(cfg, backend=bad_backend, sleep_fn=lambda _: None)
    try:
        bad_transport.connect(secret="wrong")
        raise AssertionError("Expected AuthenticationError")
    except AuthenticationError:
        assert bad_transport.state == ConnectionState.ERROR


def test_serial_transport_timeout_raises_timeout_error() -> None:
    backend = FakeSerialBackend([])
    cfg = ConnectionConfig(
        transport_type=TransportType.SERIAL,
        serial_port="COM7",
        timeout_seconds=0.15,
        retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
    )
    transport = SerialTransport(cfg, backend=backend, sleep_fn=lambda _: None)
    transport.connect()
    try:
        transport.send_command("show version", timeout_seconds=0.02)
        raise AssertionError("Expected TimeoutError")
    except TimeoutError:
        pass


def test_ssh_transport_retries_transient_but_never_retries_auth() -> None:
    transient_backend = FakeSshBackend(fail_transient_count=2)
    cfg = ConnectionConfig(
        transport_type=TransportType.SSH,
        host="10.10.10.1",
        username="netops",
        retry_policy=RetryPolicy(max_attempts=3, initial_delay_seconds=0.0),
    )
    ssh = SshTransport(cfg, backend=transient_backend, sleep_fn=lambda _: None)
    ssh.connect(secret="ssh-secret-123")
    assert transient_backend.connect_attempts == 3
    assert ssh.send_command("show version").output == "Cisco IOS XE 17.9"

    auth_backend = FakeSshBackend(fail_auth=True)
    ssh_fail = SshTransport(cfg, backend=auth_backend, sleep_fn=lambda _: None)
    try:
        ssh_fail.connect(secret="bad")
        raise AssertionError("Expected AuthenticationError")
    except AuthenticationError:
        assert auth_backend.connect_attempts == 1


def test_netconf_restconf_and_vendor_api_transports() -> None:
    netconf = NetconfTransport(
        ConnectionConfig(transport_type=TransportType.NETCONF, host="10.0.0.1", username="admin"),
        backend=FakeNetconfBackend(),
    )
    netconf.connect(secret="nc-pass")
    assert "source='running'" in netconf.send_command("running").output
    cfg_res = netconf.send_config_commands(["<config><hostname>R1</hostname></config>"])
    assert "<ok/>" in cfg_res[0].output

    attempts = {"count": 0}

    def restconf_handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if request.url.path == "/restconf/data/ietf-interfaces:interfaces":
            if attempts["count"] == 2:
                return httpx.Response(503, text="busy")
            return httpx.Response(200, json={"ietf-interfaces:interfaces": []})
        if request.method == "PATCH":
            return httpx.Response(204, text="")
        return httpx.Response(200, json={"status": "ok"})

    restconf = RestconfTransport(
        ConnectionConfig(
            transport_type=TransportType.RESTCONF,
            host="10.0.0.2",
            username="rest",
            retry_policy=RetryPolicy(max_attempts=2, initial_delay_seconds=0.0),
        ),
        http_transport=httpx.MockTransport(restconf_handler),
    )
    restconf.connect(secret="rest-secret")
    resp = restconf.send_command("/restconf/data/ietf-interfaces:interfaces")
    assert "ietf-interfaces" in resp.output
    patch_res = restconf.send_config_commands(
        ['PATCH /restconf/data/ietf-system:system {"hostname": "SW1"}']
    )
    assert patch_res[0].exit_code == 204

    def vendor_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-API-Key") != "forti-secret-token":
            return httpx.Response(401, text="Unauthorized")
        return httpx.Response(200, text=json.dumps({"results": {"hostname": "FGT-CORE"}}))

    vendor = VendorApiTransport(
        ConnectionConfig(
            transport_type=TransportType.VENDOR_API,
            host="10.0.0.254",
            metadata={"auth_header": "X-API-Key"},
            retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
        ),
        http_transport=httpx.MockTransport(vendor_handler),
    )
    vendor.connect(secret="forti-secret-token")
    assert "FGT-CORE" in vendor.call_api("GET", "/api/v2/monitor/system/status").output

    bad_vendor = VendorApiTransport(
        ConnectionConfig(
            transport_type=TransportType.VENDOR_API,
            host="10.0.0.254",
            metadata={"auth_header": "X-API-Key"},
            retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
        ),
        http_transport=httpx.MockTransport(vendor_handler),
    )
    try:
        bad_vendor.connect(secret="wrong-token")
        raise AssertionError("Expected AuthenticationError")
    except AuthenticationError:
        pass


def test_session_manager_locks_com_redacts_transcript_and_enforces_approval(
    tmp_path: Path,
    tmp_runtime_settings: NEASettings,
) -> None:
    backend_vault = InMemoryCredentialBackend()
    redactor = SecretRedactor()
    container = AppContainer(tmp_runtime_settings, credential_backend=backend_vault)
    container.startup()
    try:
        cred_id = "cred-r1-ssh"
        secret_value = "SuperSecret!Pass#99"
        enable_value = "EnableSecret!88"
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key=cred_id,
                scope="device",
                secret_value=SecretStr(secret_value),
                username_hint="netops",
            )
        )

        with session_scope(container.session_factory) as db:
            project_id = str(uuid.uuid4())
            device_id = str(uuid.uuid4())
            workflow_id = str(uuid.uuid4())
            approval_pending_id = str(uuid.uuid4())
            approval_valid_id = str(uuid.uuid4())
            approval_invalidated_id = str(uuid.uuid4())
            db.add(
                ProjectModel(
                    id=project_id,
                    name="Phase2 Integration Lab",
                    environment="lab",
                    status="active",
                )
            )
            db.flush()
            db.add(
                DeviceModel(
                    id=device_id,
                    project_id=project_id,
                    hostname="CORE-R1",
                    management_ip="10.20.0.1",
                    vendor="cisco",
                    discovery_state="Authenticated",
                )
            )
            db.add(
                WorkflowModel(
                    id=workflow_id,
                    project_id=project_id,
                    workflow_type="network-deployment",
                    status="WAITING_APPROVAL",
                )
            )
            db.flush()
            db.add(
                ApprovalModel(
                    id=approval_pending_id,
                    project_id=project_id,
                    workflow_id=workflow_id,
                    device_id=device_id,
                    approval_level="L2",
                    status="pending",
                    diff_hash="abc",
                )
            )
            db.add(
                ApprovalModel(
                    id=approval_invalidated_id,
                    project_id=project_id,
                    workflow_id=workflow_id,
                    device_id=device_id,
                    approval_level="L2",
                    status="invalidated",
                    diff_hash="abc",
                )
            )
            db.add(
                ApprovalModel(
                    id=approval_valid_id,
                    project_id=project_id,
                    workflow_id=workflow_id,
                    device_id=device_id,
                    approval_level="L2",
                    status="approved",
                    approved_by="user",
                    diff_hash="def",
                )
            )

        ssh_cfg = ConnectionConfig(
            transport_type=TransportType.SSH,
            host="10.20.0.1",
            username="netops",
            credential_id=cred_id,
            retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
        )
        fake_ssh = FakeSshBackend(
            command_outputs={
                "show running-config": (
                    f"username admin password {secret_value}\n"
                    f"enable secret {enable_value}\n"
                    "hostname CORE-R1"
                )
            }
        )
        ssh_transport = SshTransport(ssh_cfg, backend=fake_ssh, sleep_fn=lambda _: None)

        session_info = container.session_manager.open_session(
            device_id=device_id,
            project_id=project_id,
            config=ssh_cfg,
            enable_secret=enable_value,
            exclusive=True,
            transport=ssh_transport,
        )

        # Duplicate exclusive target lock must fail with ConflictError
        try:
            container.session_manager.open_session(
                device_id=device_id,
                project_id=project_id,
                config=ssh_cfg,
                exclusive=True,
                transport=SshTransport(ssh_cfg, backend=FakeSshBackend()),
            )
            raise AssertionError("Expected ConflictError on locked target")
        except ConflictError:
            pass

        # Read command runs and transcript must redact every byte of secret
        container.session_manager.execute(session_info.session_id, "show running-config")
        transcript_text = Path(session_info.transcript_path).read_text(encoding="utf-8")
        assert secret_value not in transcript_text
        assert enable_value not in transcript_text
        assert REDACTED_TOKEN in transcript_text

        # Approval gate checks on execute_config
        try:
            container.session_manager.execute_config(
                session_info.session_id,
                ["hostname CORE-R1"],
                approval_token_id=None,
            )
            raise AssertionError("Expected ApprovalRequiredError")
        except ApprovalRequiredError:
            pass

        try:
            container.session_manager.execute_config(
                session_info.session_id,
                ["hostname CORE-R1"],
                approval_token_id=approval_pending_id,
            )
            raise AssertionError("Expected ApprovalRequiredError for pending token")
        except ApprovalRequiredError:
            pass

        try:
            container.session_manager.execute_config(
                session_info.session_id,
                ["hostname CORE-R1"],
                approval_token_id=approval_invalidated_id,
            )
            raise AssertionError("Expected ApprovalInvalidatedError")
        except ApprovalInvalidatedError:
            pass

        cfg_res = container.session_manager.execute_config(
            session_info.session_id,
            ["hostname CORE-R1"],
            approval_token_id=approval_valid_id,
        )
        assert "configured:hostname CORE-R1" in cfg_res[0].output

        container.session_manager.close_session(session_info.session_id)
        with session_scope(container.session_factory) as db:
            db_row = db.get(DeviceSessionModel, session_info.session_id)
            assert db_row is not None
            assert db_row.status == "DISCONNECTED"
            assert db_row.ended_at is not None

        # Standalone COM exclusive lock check without DB requirement
        mgr = ConnectionSessionManager(
            transcripts_dir=tmp_path / "standalone_transcripts",
            redactor=redactor,
        )
        com_cfg = ConnectionConfig(
            transport_type=TransportType.SERIAL,
            serial_port="COM3",
            retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
        )
        mgr.open_session(
            device_id="dev-com3",
            config=com_cfg,
            transport=SerialTransport(
                com_cfg,
                backend=FakeSerialBackend([b"Switch#"]),
                sleep_fn=lambda _: None,
            ),
        )
        try:
            mgr.open_session(
                device_id="dev-com3-b",
                config=com_cfg,
                transport=SerialTransport(
                    com_cfg,
                    backend=FakeSerialBackend([b"Switch#"]),
                    sleep_fn=lambda _: None,
                ),
            )
            raise AssertionError("Expected ConflictError for busy COM3 lock")
        except ConflictError:
            pass
        mgr.close_all()
        assert mgr.list_sessions() == []
    finally:
        container.shutdown()


def test_connection_config_validation() -> None:
    try:
        ConnectionConfig(transport_type=TransportType.SERIAL)
        raise AssertionError("Expected validation error without serial_port")
    except ValueError:
        pass
    try:
        ConnectionConfig(transport_type=TransportType.SSH)
        raise AssertionError("Expected validation error without host")
    except ValueError:
        pass
    err = ValidationError("ok")
    assert "ok" in str(err)

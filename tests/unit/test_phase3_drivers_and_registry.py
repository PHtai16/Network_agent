"""Phase 3 tests: Generic Driver SDK, registries, Wave 1 parsers, and safety gates."""

from __future__ import annotations

import uuid

from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.exceptions import (
    ApprovalRequiredError,
    DeviceError,
    NotFoundError,
)
from database.models.entities import (
    ApprovalModel,
    DeviceModel,
    ProjectModel,
    WorkflowModel,
)
from database.session import session_scope
from drivers.base.models import (
    DeviceCapabilityProfile,
    DriverOperation,
    VerificationStatus,
)
from drivers.base.registry import identify_vendor_from_output
from drivers.base.sdk import BaseDeviceDriver
from security.credentials.vault import InMemoryCredentialBackend
from transports.base import ConnectionConfig, ConnectionState, RetryPolicy, TransportType


class ScriptedSshBackend:
    """Deterministic scripted SSH backend keyed by command string."""

    def __init__(self, responses: dict[str, str]) -> None:
        self._responses = responses
        self._connected = False
        self.executed_config: list[list[str]] = []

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
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        del timeout_seconds
        return self._responses.get(command, "")

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        del timeout_seconds
        self.executed_config.append(commands)
        return "\n".join(f"applied:{cmd}" for cmd in commands)


def _open_driver_session(
    container: AppContainer,
    driver: BaseDeviceDriver,
    *,
    device_id: str,
    project_id: str,
    host: str,
    responses: dict[str, str],
) -> tuple[str, ScriptedSshBackend]:
    from transports.ssh.connector import SshTransport

    backend = ScriptedSshBackend(responses)
    cfg = ConnectionConfig(
        transport_type=TransportType.SSH,
        host=host,
        username="netops",
        retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
    )
    info = driver.connect(
        device_id=device_id,
        project_id=project_id,
        config=cfg,
        secret="mock-pass",
        transport=SshTransport(cfg, backend=backend, sleep_fn=lambda _: None),
    )
    return info.session_id, backend


def test_driver_sdk_clean_boundary_and_vendor_identification() -> None:
    required_methods = (
        "identify_device",
        "connect",
        "disconnect",
        "collect_facts",
        "discover_interfaces",
        "discover_vlans",
        "discover_neighbors",
        "get_running_config",
        "validate_vendor_syntax",
        "backup_config",
        "apply_config",
        "verify_state",
        "restore_config",
    )
    for method_name in required_methods:
        assert hasattr(BaseDeviceDriver, method_name)
    assert not hasattr(BaseDeviceDriver, "generate_config")
    assert not hasattr(BaseDeviceDriver, "evaluate_policy")

    cisco_id = identify_vendor_from_output(
        "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software, Version 17.9.4a\n"
        "Model Number: C9300-48P\n"
    )
    assert cisco_id.vendor == "cisco"
    assert cisco_id.model == "C9300-48P"
    assert cisco_id.os_family == "IOS"
    assert cisco_id.os_version == "17.9.4a"
    assert cisco_id.confidence >= 0.9

    mikrotik_id = identify_vendor_from_output(
        "platform: MikroTik\nboard-name: CCR2004-1G-12S+2XS\nversion: 7.14.2 (stable)\n"
    )
    assert mikrotik_id.vendor == "mikrotik"
    assert mikrotik_id.model == "CCR2004-1G-12S+2XS"
    assert mikrotik_id.os_version == "7.14.2"

    forti_id = identify_vendor_from_output(
        "Version: FortiGate-100F v7.2.7,build1577,240131\nHostname: FW-EDGE\n"
    )
    assert forti_id.vendor == "fortinet"
    assert forti_id.model == "FortiGate-100F"
    assert "v7.2.7" in forti_id.os_version

    assert identify_vendor_from_output("Juniper Junos OS 23.2R1").vendor == "juniper"
    assert identify_vendor_from_output("Huawei VRP software").vendor == "huawei"
    assert identify_vendor_from_output("ArubaOS-CX Switch").vendor == "aruba"
    assert identify_vendor_from_output("Ruijie RGOS 11.4").vendor == "ruijie"
    assert identify_vendor_from_output("TP-Link Omada JetStream").vendor == "tp-link"
    assert identify_vendor_from_output("H3C Comware Software V7").vendor == "h3c"
    assert identify_vendor_from_output("Peplink Balance 310X Firmware 8.4").vendor == "peplink"
    assert identify_vendor_from_output("").vendor == "unknown"


def test_wave1_drivers_parse_and_validate_cross_vendor_syntax(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        # Wave 2 vendors remain NOT_IMPLEMENTED and raise NotFoundError on get_driver
        for w2_vendor in ("tp-link", "juniper", "huawei", "ruijie", "aruba", "h3c", "peplink"):
            prof = container.capability_registry.resolve(w2_vendor)
            assert prof.verification_status == VerificationStatus.NOT_IMPLEMENTED
            assert container.driver_registry.has_driver(w2_vendor) is False
            try:
                container.driver_registry.get_driver(
                    w2_vendor, session_manager=container.session_manager
                )
                raise AssertionError(f"Expected NotFoundError for Wave 2 vendor {w2_vendor}")
            except NotFoundError:
                pass

        with session_scope(container.session_factory) as db:
            project_id = str(uuid.uuid4())
            cisco_id = str(uuid.uuid4())
            mt_id = str(uuid.uuid4())
            fg_id = str(uuid.uuid4())
            wf_id = str(uuid.uuid4())
            approval_id = str(uuid.uuid4())
            db.add(ProjectModel(id=project_id, name="Phase3 Driver Lab", environment="lab"))
            db.flush()
            for dev_id, host, ip, vnd in (
                (cisco_id, "CORE-SW1", "10.30.0.10", "cisco"),
                (mt_id, "GW-EDGE", "10.30.0.1", "mikrotik"),
                (fg_id, "FW-MAIN", "10.30.0.2", "fortinet"),
            ):
                db.add(
                    DeviceModel(
                        id=dev_id,
                        project_id=project_id,
                        hostname=host,
                        management_ip=ip,
                        vendor=vnd,
                        discovery_state="Authenticated",
                    )
                )
            db.add(
                WorkflowModel(
                    id=wf_id,
                    project_id=project_id,
                    workflow_type="network-deployment",
                    status="WAITING_APPROVAL",
                )
            )
            db.flush()
            db.add(
                ApprovalModel(
                    id=approval_id,
                    project_id=project_id,
                    workflow_id=wf_id,
                    device_id=cisco_id,
                    approval_level="L2",
                    diff_hash="deadbeef",
                    status="approved",
                    approved_by="operator",
                )
            )

        # 1. CiscoDriver
        cisco_drv = container.driver_registry.get_driver(
            "cisco", session_manager=container.session_manager
        )
        cisco_responses: dict[str, str] = {
            "show version": (
                "Cisco IOS XE Software, Version 17.9.4a\n"
                "CORE-SW1 uptime is 2 days, 3 hours, 15 minutes\n"
                "Processor board ID FDO24110ABC\n"
                "Model Number: C9300-48P\n"
            ),
            "show ip interface brief": (
                "Interface IP-Address OK? Method Status Protocol\n"
                "Vlan10 10.30.0.10 YES NVRAM up up\n"
                "GigabitEthernet1/0/1 unassigned YES unset up up\n"
                "GigabitEthernet1/0/2 unassigned YES unset administratively down down\n"
            ),
            "show vlan brief": (
                "10 MGMT active Gi1/0/1, Gi1/0/3\n"
                "20 CAMERA active Gi1/0/4\n"
            ),
            "show cdp neighbors detail": (
                "-------------------------\n"
                "Device ID: DIST-SW1\n"
                "IP address: 10.30.0.11\n"
                "Platform: cisco C9200L-24P-4G,\n"
                "Interface: GigabitEthernet1/0/48, Port ID (outgoing port): GigabitEthernet1/0/24\n"
            ),
            "show lldp neighbors detail": "",
            "show running-config": "hostname CORE-SW1\nvlan 20\n name CAMERA\n",
        }
        c_sid, c_backend = _open_driver_session(
            container,
            cisco_drv,
            device_id=cisco_id,
            project_id=project_id,
            host="10.30.0.10",
            responses=cisco_responses,
        )
        c_facts = cisco_drv.collect_facts(c_sid)
        assert c_facts.hostname == "CORE-SW1"
        assert c_facts.serial_number == "FDO24110ABC"
        assert c_facts.management_ip == "10.30.0.10"
        assert c_facts.uptime_seconds == (2 * 86400 + 3 * 3600 + 15 * 60)
        assert len(cisco_drv.discover_interfaces(c_sid)) == 3
        assert [v.vlan_id for v in cisco_drv.discover_vlans(c_sid)] == [10, 20]
        c_nbrs = cisco_drv.discover_neighbors(c_sid)
        assert len(c_nbrs) == 1 and c_nbrs[0].neighbor_hostname == "DIST-SW1"
        backup = cisco_drv.backup_config(c_sid)
        assert len(backup.sha256) == 64
        assert cisco_drv.verify_state(
            c_sid,
            expectations={"expected_hostname": "CORE-SW1", "required_interfaces_up": ["Vlan10"]},
        ).passed is True

        assert cisco_drv.validate_vendor_syntax(["/interface/vlan/add name=v10"]).valid is False
        assert cisco_drv.validate_vendor_syntax(["config system global"]).valid is False
        assert cisco_drv.validate_vendor_syntax(["vlan 30", "name STAFF"]).valid is True

        # Approval gate checks on Driver.apply_config & restore_config
        try:
            cisco_drv.apply_config(c_sid, ["hostname CORE-SW1"], approval_token_id=None)
            raise AssertionError("Expected ApprovalRequiredError")
        except ApprovalRequiredError:
            pass
        try:
            cisco_drv.restore_config(c_sid, "hostname CORE-SW1", approval_token_id=None)
            raise AssertionError("Expected ApprovalRequiredError on restore_config")
        except ApprovalRequiredError:
            pass

        cisco_drv.apply_config(c_sid, ["vlan 30", "name STAFF"], approval_token_id=approval_id)
        expected_cmds = ["configure terminal", "vlan 30", "name STAFF", "end"]
        assert c_backend.executed_config[0] == expected_cmds
        assert c_backend.executed_config[1] == ["write memory"]
        closed_cisco = cisco_drv.disconnect(c_sid)
        assert closed_cisco.state == ConnectionState.DISCONNECTED

        # 2. MikroTikDriver
        mt_drv = container.driver_registry.get_driver(
            "mikrotik", session_manager=container.session_manager
        )
        mt_responses: dict[str, str] = {
            "/system/resource/print": "version: 7.14.2 (stable)\nboard-name: RB5009UG+S+\n",
            "/system/identity/print": "name: GW-EDGE\n",
            "/system/routerboard/print": "serial-number: HE60801122\n",
            "/ip/address/print detail": '0 address=10.30.0.1/24 interface="bridge"\n',
            "/interface/print detail": (
                '0 R name="ether1" mac-address=AA:BB:CC:00:00:01 comment="WAN"\n'
                '1 X name="ether2" mac-address=AA:BB:CC:00:00:02\n'
            ),
            "/interface/vlan/print detail": (
                '0 R name="vlan20-cam" vlan-id=20 interface="bridge"\n'
            ),
            "/ip/neighbor/print detail": (
                '0 interface=ether1 address=10.30.0.10 identity="CORE-SW1" '
                'platform="Cisco" interface-name="Gi1/0/1"\n'
            ),
            "/export terse": "/interface/bridge/add name=bridge\n",
        }
        m_sid, _ = _open_driver_session(
            container,
            mt_drv,
            device_id=mt_id,
            project_id=project_id,
            host="10.30.0.1",
            responses=mt_responses,
        )
        m_facts = mt_drv.collect_facts(m_sid)
        assert m_facts.hostname == "GW-EDGE"
        assert m_facts.model == "RB5009UG+S+"
        assert m_facts.serial_number == "HE60801122"
        assert mt_drv.discover_interfaces(m_sid)[1].admin_status == "down"
        assert mt_drv.discover_vlans(m_sid)[0].vlan_id == 20
        assert mt_drv.discover_neighbors(m_sid)[0].neighbor_hostname == "CORE-SW1"
        bad_cisco_syntax = mt_drv.validate_vendor_syntax(
            ["configure terminal", "switchport mode trunk"]
        )
        assert bad_cisco_syntax.valid is False
        assert mt_drv.validate_vendor_syntax(["/ip/address/add address=10.0.0.1/24"]).valid is True
        mt_drv.disconnect(m_sid)

        # 3. FortinetDriver
        fg_drv = container.driver_registry.get_driver(
            "fortinet", session_manager=container.session_manager
        )
        fg_responses: dict[str, str] = {
            "get system status": (
                "Version: FortiGate-100F v7.2.7,build1577,240131\n"
                "Serial-Number: FG100FTK21000001\n"
                "Hostname: FW-MAIN\n"
            ),
            "get system interface": (
                "== [ port1 ]\nname: port1 ip: 10.30.0.2 255.255.255.0 status: up\n"
                "== [ cam_v20 ]\nname: cam_v20 ip: 10.20.20.1 255.255.255.0 status: up vlanid: 20\n"
            ),
            "get system lldp neighbor-list": (
                "port1 CORE-SW1 GigabitEthernet1/0/24 10.30.0.10\n"
            ),
            "show full-configuration": "config system global\n set hostname FW-MAIN\nend\n",
        }
        f_sid, _ = _open_driver_session(
            container,
            fg_drv,
            device_id=fg_id,
            project_id=project_id,
            host="10.30.0.2",
            responses=fg_responses,
        )
        f_facts = fg_drv.collect_facts(f_sid)
        assert f_facts.hostname == "FW-MAIN"
        assert f_facts.serial_number == "FG100FTK21000001"
        assert len(fg_drv.discover_interfaces(f_sid)) == 2
        assert fg_drv.discover_vlans(f_sid)[0].vlan_id == 20
        assert fg_drv.discover_neighbors(f_sid)[0].neighbor_hostname == "CORE-SW1"
        assert fg_drv.validate_vendor_syntax(["config system global", "end"]).valid is True
        assert fg_drv.validate_vendor_syntax(["config system global"]).valid is False
        assert fg_drv.validate_vendor_syntax(["/interface/vlan/print"]).valid is False
        fg_drv.disconnect(f_sid)
    finally:
        container.shutdown()


def test_capability_gating_blocks_unsupported_operation_and_protocol(
    tmp_runtime_settings: NEASettings,
) -> None:
    from drivers.cisco.driver import CiscoDriver

    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        restricted_profile = DeviceCapabilityProfile(
            vendor="cisco",
            supported_protocols=[TransportType.SSH],
            supported_operations=[DriverOperation.IDENTIFY_DEVICE],
            unsupported_operations=[DriverOperation.DISCOVER_VLANS],
        )
        drv = CiscoDriver(
            session_manager=container.session_manager,
            capability_profile=restricted_profile,
        )
        try:
            drv.ensure_operation_supported(DriverOperation.DISCOVER_VLANS)
            raise AssertionError("Expected DeviceError for unsupported DISCOVER_VLANS")
        except DeviceError:
            pass
        try:
            drv.connect(
                device_id="d1",
                config=ConnectionConfig(transport_type=TransportType.NETCONF, host="10.0.0.9"),
            )
            raise AssertionError("Expected DeviceError for unsupported NETCONF protocol")
        except DeviceError:
            pass
    finally:
        container.shutdown()

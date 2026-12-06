"""Fortinet FortiGate FortiOS device driver implementation."""

from __future__ import annotations

import re
from typing import Any

from drivers.base.models import (
    DeviceIdentity,
    DiscoveredInterface,
    DiscoveredNeighbor,
    DiscoveredVlan,
    DriverOperation,
    NormalizedDeviceFacts,
    StateVerificationReport,
    SyntaxValidationResult,
)
from drivers.base.registry import identify_vendor_from_output
from drivers.base.sdk import BaseDeviceDriver


class FortinetDriver(BaseDeviceDriver):
    """Atomic operational driver for Fortinet FortiGate firewalls (FortiOS)."""

    vendor: str = "fortinet"

    def identify_device(self, session_id: str) -> DeviceIdentity:
        """Identify FortiGate model and FortiOS build via 'get system status'."""
        self.ensure_operation_supported(DriverOperation.IDENTIFY_DEVICE)
        res = self._run_read(session_id, "get system status")
        return identify_vendor_from_output(res.output)

    def collect_facts(self, session_id: str) -> NormalizedDeviceFacts:
        """Collect FortiGate hostname, model, FortiOS version, serial, and mgmt IP."""
        self.ensure_operation_supported(DriverOperation.COLLECT_FACTS)
        status_out = self._run_read(session_id, "get system status").output
        identity = identify_vendor_from_output(status_out)

        host_match = re.search(r"Hostname:\s*(\S+)", status_out, re.IGNORECASE)
        serial_match = re.search(r"Serial-Number:\s*(\S+)", status_out, re.IGNORECASE)
        interfaces = self.discover_interfaces(session_id)
        mgmt_ip = next((iface.ip_address for iface in interfaces if iface.ip_address), None)

        return NormalizedDeviceFacts(
            hostname=host_match.group(1) if host_match else "FortiGate",
            vendor="fortinet",
            model=identity.model,
            os_version=identity.os_version,
            serial_number=serial_match.group(1) if serial_match else None,
            management_ip=mgmt_ip,
            raw_summary={"os_family": "FortiOS"},
        )

    def discover_interfaces(self, session_id: str) -> list[DiscoveredInterface]:
        """Parse 'get system interface' output into normalized interfaces."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_INTERFACES)
        output = self._run_read(session_id, "get system interface").output
        interfaces: list[DiscoveredInterface] = []
        blocks = re.split(r"==\s*\[\s*([^\]]+)\s*\]", output)
        # re.split yields [preamble, name1, body1, name2, body2, ...]
        if len(blocks) >= 3:
            for idx in range(1, len(blocks) - 1, 2):
                name = blocks[idx].strip()
                body = blocks[idx + 1]
                ip_match = re.search(r"ip:\s*(\d+\.\d+\.\d+\.\d+)", body, re.IGNORECASE)
                status_match = re.search(r"status:\s*(up|down)", body, re.IGNORECASE)
                ip_val = ip_match.group(1) if ip_match else None
                if ip_val == "0.0.0.0":  # noqa: S104
                    ip_val = None
                oper = status_match.group(1).lower() if status_match else "unknown"
                interfaces.append(
                    DiscoveredInterface(
                        name=name,
                        ip_address=ip_val,
                        admin_status="up" if oper != "down" else "down",
                        oper_status=oper,
                    )
                )
        else:
            for line in output.splitlines():
                line_match = re.search(
                    r"name:\s*(\S+).*?ip:\s*(\d+\.\d+\.\d+\.\d+).*?status:\s*(up|down)",
                    line,
                    re.IGNORECASE,
                )
                if line_match:
                    ip_val = None if line_match.group(2) == "0.0.0.0" else line_match.group(2)  # noqa: S104
                    interfaces.append(
                        DiscoveredInterface(
                            name=line_match.group(1),
                            ip_address=ip_val,
                            admin_status=line_match.group(3).lower(),
                            oper_status=line_match.group(3).lower(),
                        )
                    )
        return interfaces

    def discover_vlans(self, session_id: str) -> list[DiscoveredVlan]:
        """Extract FortiOS VLAN subinterfaces declared in 'get system interface'."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_VLANS)
        output = self._run_read(session_id, "get system interface").output
        vlans: list[DiscoveredVlan] = []
        blocks = re.split(r"==\s*\[\s*([^\]]+)\s*\]", output)
        if len(blocks) >= 3:
            for idx in range(1, len(blocks) - 1, 2):
                name = blocks[idx].strip()
                body = blocks[idx + 1]
                vid_match = re.search(r"vlanid:\s*(\d+)", body, re.IGNORECASE)
                if vid_match:
                    vid = int(vid_match.group(1))
                    if 1 <= vid <= 4094:
                        vlans.append(
                            DiscoveredVlan(
                                vlan_id=vid,
                                name=name,
                                status="active",
                                ports=[name],
                            )
                        )
        return vlans

    def discover_neighbors(self, session_id: str) -> list[DiscoveredNeighbor]:
        """Parse 'get system lldp neighbor-list' into normalized neighbor entries."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_NEIGHBORS)
        output = self._run_read(session_id, "get system lldp neighbor-list").output
        neighbors: list[DiscoveredNeighbor] = []
        row_re = re.compile(
            r"^(\S+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+|-)",
            re.IGNORECASE,
        )
        for raw_line in output.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.lower().startswith(("port ", "port\t", "local ", "---")):
                continue
            match = row_re.match(stripped)
            if match:
                local_port, remote_host, remote_port, mgmt_ip = match.groups()
                neighbors.append(
                    DiscoveredNeighbor(
                        local_interface=local_port,
                        neighbor_hostname=remote_host,
                        neighbor_interface=remote_port,
                        neighbor_ip=None if mgmt_ip == "-" else mgmt_ip,
                        protocol="LLDP",
                        evidence_source="get system lldp neighbor-list",
                    )
                )
        return neighbors

    def get_running_config(self, session_id: str) -> str:
        """Retrieve FortiGate full configuration."""
        self.ensure_operation_supported(DriverOperation.GET_RUNNING_CONFIG)
        return self._run_read(session_id, "show full-configuration").output

    def validate_vendor_syntax(self, config_lines: list[str]) -> SyntaxValidationResult:
        """Validate FortiOS block balance and reject Cisco/MikroTik commands."""
        self.ensure_operation_supported(DriverOperation.VALIDATE_VENDOR_SYNTAX)
        cleaned = [line.strip() for line in config_lines if line.strip()]
        if not cleaned:
            return SyntaxValidationResult(
                valid=False,
                vendor="fortinet",
                errors=["Configuration payload cannot be empty"],
            )
        errors: list[str] = []
        warnings: list[str] = []
        config_depth = 0
        edit_depth = 0
        for idx, line in enumerate(cleaned, start=1):
            lower = line.lower()
            if lower.startswith("/interface") or lower.startswith("/ip ") or lower.startswith("/"):
                errors.append(f"Line {idx}: RouterOS slash syntax '{line}' is invalid on FortiOS")
            elif lower == "configure terminal" or lower.startswith(
                (
                    "switchport ",
                    "interface gigabitethernet",
                    "interface vlan",
                    "ip dhcp pool",
                    "ip route ",
                    "hostname ",
                    "vlan ",
                )
            ):
                errors.append(f"Line {idx}: Cisco IOS syntax '{line}' is invalid on FortiOS")
            elif lower.startswith("config "):
                config_depth += 1
            elif lower == "end":
                config_depth -= 1
                if config_depth < 0:
                    errors.append(f"Line {idx}: Unexpected 'end' without matching 'config'")
            elif lower.startswith("edit "):
                edit_depth += 1
            elif lower == "next":
                edit_depth -= 1
                if edit_depth < 0:
                    errors.append(f"Line {idx}: Unexpected 'next' without matching 'edit'")
            elif lower in {"execute reboot", "execute factoryreset"}:
                warnings.append(f"Line {idx}: High-impact FortiOS execute command detected")

        if config_depth != 0:
            errors.append(f"Unbalanced FortiOS config/end blocks (remaining depth={config_depth})")
        if edit_depth != 0:
            errors.append(f"Unbalanced FortiOS edit/next blocks (remaining depth={edit_depth})")

        return SyntaxValidationResult(
            valid=not errors,
            vendor="fortinet",
            errors=errors,
            warnings=warnings,
        )

    def verify_state(
        self,
        session_id: str,
        *,
        expectations: dict[str, Any] | None = None,
    ) -> StateVerificationReport:
        """Verify FortiGate system status and interface expectations."""
        self.ensure_operation_supported(DriverOperation.VERIFY_STATE)
        checks_run = ["discover_interfaces"]
        findings: list[str] = []
        interfaces = self.discover_interfaces(session_id)
        if expectations:
            if expected_hostname := expectations.get("expected_hostname"):
                checks_run.append("collect_facts.hostname")
                facts = self.collect_facts(session_id)
                if facts.hostname != expected_hostname:
                    findings.append(
                        f"Expected hostname '{expected_hostname}', observed '{facts.hostname}'"
                    )
            if req_ifaces := expectations.get("required_interfaces_up"):
                checks_run.append("interfaces_up")
                by_name = {iface.name: iface for iface in interfaces}
                for req in req_ifaces:
                    iface = by_name.get(req)
                    if iface is None or iface.oper_status != "up":
                        findings.append(f"Required interface '{req}' is not up")
        return StateVerificationReport(
            passed=not findings,
            checks_run=checks_run,
            findings=findings,
        )

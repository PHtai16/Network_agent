"""MikroTik RouterOS device driver implementation."""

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


def _parse_routeros_kv_blocks(output: str) -> list[dict[str, str]]:
    """Parse RouterOS 'print detail' / 'print' key=value blocks cleanly."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    kv_re = re.compile(r'([A-Za-z0-9-]+)=("[^"]*"|\S+)')
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            if current:
                blocks.append(current)
                current = {}
            continue
        if re.match(r"^\d+\s+", line) and current:
            blocks.append(current)
            current = {}
        flag_match = re.match(r"^\d+\s+([A-Z]+)\s+", line)
        if flag_match:
            current["_flags"] = flag_match.group(1)
        for key, val in kv_re.findall(line):
            current[key] = val.strip('"')
    if current:
        blocks.append(current)
    return blocks


def _parse_colon_kv(output: str) -> dict[str, str]:
    """Parse 'key: value' RouterOS summary blocks like /system/resource/print."""
    parsed: dict[str, str] = {}
    for raw_line in output.splitlines():
        if ":" not in raw_line:
            continue
        key, val = raw_line.split(":", 1)
        parsed[key.strip().lower()] = val.strip()
    return parsed


class MikroTikDriver(BaseDeviceDriver):
    """Atomic operational driver for MikroTik RouterOS devices."""

    vendor: str = "mikrotik"

    def identify_device(self, session_id: str) -> DeviceIdentity:
        """Identify RouterOS version and board name via /system/resource/print."""
        self.ensure_operation_supported(DriverOperation.IDENTIFY_DEVICE)
        res = self._run_read(session_id, "/system/resource/print")
        return identify_vendor_from_output(res.output)

    def collect_facts(self, session_id: str) -> NormalizedDeviceFacts:
        """Collect RouterOS identity, board model, firmware version, and serial."""
        self.ensure_operation_supported(DriverOperation.COLLECT_FACTS)
        res_kv = _parse_colon_kv(self._run_read(session_id, "/system/resource/print").output)
        id_kv = _parse_colon_kv(self._run_read(session_id, "/system/identity/print").output)
        rb_kv = _parse_colon_kv(self._run_read(session_id, "/system/routerboard/print").output)
        ip_out = self._run_read(session_id, "/ip/address/print detail").output
        ip_blocks = _parse_routeros_kv_blocks(ip_out)

        mgmt_ip: str | None = None
        for block in ip_blocks:
            addr = block.get("address", "")
            if addr:
                mgmt_ip = addr.split("/", 1)[0]
                break

        return NormalizedDeviceFacts(
            hostname=id_kv.get("name", "MikroTik"),
            vendor="mikrotik",
            model=res_kv.get("board-name", rb_kv.get("model", "unknown")),
            os_version=res_kv.get("version", "unknown"),
            serial_number=rb_kv.get("serial-number"),
            management_ip=mgmt_ip,
            raw_summary={
                "architecture": res_kv.get("architecture-name", ""),
                "uptime": res_kv.get("uptime", ""),
            },
        )

    def discover_interfaces(self, session_id: str) -> list[DiscoveredInterface]:
        """Parse /interface/print detail into normalized interfaces."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_INTERFACES)
        output = self._run_read(session_id, "/interface/print detail").output
        interfaces: list[DiscoveredInterface] = []
        for block in _parse_routeros_kv_blocks(output):
            name = block.get("name")
            if not name:
                continue
            flags = block.get("_flags", "")
            admin = "down" if "X" in flags else "up"
            oper = "up" if ("R" in flags and "X" not in flags) else "down"
            interfaces.append(
                DiscoveredInterface(
                    name=name,
                    mac_address=block.get("mac-address"),
                    admin_status=admin,
                    oper_status=oper,
                    description=block.get("comment", ""),
                )
            )
        return interfaces

    def discover_vlans(self, session_id: str) -> list[DiscoveredVlan]:
        """Parse /interface/vlan/print detail into normalized VLAN inventory."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_VLANS)
        output = self._run_read(session_id, "/interface/vlan/print detail").output
        vlans: list[DiscoveredVlan] = []
        for block in _parse_routeros_kv_blocks(output):
            vid_str = block.get("vlan-id")
            name = block.get("name")
            if not vid_str or not vid_str.isdigit() or not name:
                continue
            vid = int(vid_str)
            if not (1 <= vid <= 4094):
                continue
            parent = block.get("interface")
            vlans.append(
                DiscoveredVlan(
                    vlan_id=vid,
                    name=name,
                    status="active",
                    ports=[parent] if parent else [],
                )
            )
        return vlans

    def discover_neighbors(self, session_id: str) -> list[DiscoveredNeighbor]:
        """Parse /ip/neighbor/print detail into normalized neighbor tuples."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_NEIGHBORS)
        output = self._run_read(session_id, "/ip/neighbor/print detail").output
        neighbors: list[DiscoveredNeighbor] = []
        for block in _parse_routeros_kv_blocks(output):
            identity = block.get("identity") or block.get("system-name")
            if not identity:
                continue
            neighbors.append(
                DiscoveredNeighbor(
                    local_interface=block.get("interface", "unknown"),
                    neighbor_hostname=identity,
                    neighbor_interface=block.get("interface-name"),
                    neighbor_ip=block.get("address"),
                    platform=block.get("platform"),
                    protocol=block.get("discovered-by", "MNDP/LLDP"),
                    evidence_source="/ip/neighbor/print detail",
                )
            )
        return neighbors

    def get_running_config(self, session_id: str) -> str:
        """Retrieve RouterOS export text."""
        self.ensure_operation_supported(DriverOperation.GET_RUNNING_CONFIG)
        return self._run_read(session_id, "/export terse").output

    def validate_vendor_syntax(self, config_lines: list[str]) -> SyntaxValidationResult:
        """Reject Cisco IOS or FortiOS commands on MikroTik RouterOS."""
        self.ensure_operation_supported(DriverOperation.VALIDATE_VENDOR_SYNTAX)
        cleaned = [line.strip() for line in config_lines if line.strip()]
        if not cleaned:
            return SyntaxValidationResult(
                valid=False,
                vendor="mikrotik",
                errors=["Configuration payload cannot be empty"],
            )
        errors: list[str] = []
        warnings: list[str] = []
        for idx, line in enumerate(cleaned, start=1):
            lower = line.lower()
            if lower == "configure terminal" or lower.startswith(
                (
                    "switchport ",
                    "interface gigabitethernet",
                    "interface vlan",
                    "ip dhcp pool",
                    "ip route ",
                    "router ospf",
                    "hostname ",
                    "vlan ",
                )
            ):
                errors.append(
                    f"Line {idx}: Cisco IOS command '{line}' is invalid on MikroTik RouterOS"
                )
            elif lower.startswith("config system") or lower.startswith("config firewall"):
                errors.append(
                    f"Line {idx}: FortiOS syntax '{line}' is invalid on MikroTik RouterOS"
                )
            elif lower.startswith("/system/reset-configuration"):
                warnings.append(f"Line {idx}: Destructive reset command detected")
        return SyntaxValidationResult(
            valid=not errors,
            vendor="mikrotik",
            errors=errors,
            warnings=warnings,
        )

    def verify_state(
        self,
        session_id: str,
        *,
        expectations: dict[str, Any] | None = None,
    ) -> StateVerificationReport:
        """Verify RouterOS interfaces and optional expectations."""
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
                        f"Expected identity '{expected_hostname}', observed '{facts.hostname}'"
                    )
            if req_ifaces := expectations.get("required_interfaces_up"):
                checks_run.append("interfaces_up")
                by_name = {iface.name: iface for iface in interfaces}
                for req in req_ifaces:
                    iface = by_name.get(req)
                    if iface is None or iface.oper_status != "up":
                        findings.append(f"Required interface '{req}' is not running")
        return StateVerificationReport(
            passed=not findings,
            checks_run=checks_run,
            findings=findings,
        )

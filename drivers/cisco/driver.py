"""Cisco IOS / IOS-XE / NX-OS device driver implementation."""

from __future__ import annotations

import logging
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

logger = logging.getLogger(__name__)


def _parse_cisco_uptime_seconds(text: str) -> int | None:
    """Convert Cisco 'uptime is X weeks, Y days, Z hours, W minutes' to seconds."""
    match = re.search(r"uptime is\s+([^\r\n]+)", text, re.IGNORECASE)
    if not match:
        return None
    phrase = match.group(1)
    units = {
        "year": 365 * 86400,
        "week": 7 * 86400,
        "day": 86400,
        "hour": 3600,
        "minute": 60,
    }
    total = 0
    found = False
    for unit, mult in units.items():
        unit_match = re.search(rf"(\d+)\s+{unit}s?", phrase, re.IGNORECASE)
        if unit_match:
            total += int(unit_match.group(1)) * mult
            found = True
    return total if found else None


class CiscoDriver(BaseDeviceDriver):
    """Atomic operational driver for Cisco IOS, IOS-XE, and NX-OS platforms."""

    vendor: str = "cisco"

    def identify_device(self, session_id: str) -> DeviceIdentity:
        """Identify Cisco platform and OS version via 'show version'."""
        self.ensure_operation_supported(DriverOperation.IDENTIFY_DEVICE)
        res = self._run_read(session_id, "show version")
        return identify_vendor_from_output(res.output)

    def collect_facts(self, session_id: str) -> NormalizedDeviceFacts:
        """Collect normalized Cisco system facts, serial number, uptime, and management IP."""
        self.ensure_operation_supported(DriverOperation.COLLECT_FACTS)
        ver_output = self._run_read(session_id, "show version").output
        identity = identify_vendor_from_output(ver_output)

        host_match = re.search(r"^([A-Za-z0-9._-]+)\s+uptime is", ver_output, re.MULTILINE)
        hostname = host_match.group(1) if host_match else "unknown"
        if hostname == "unknown":
            cfg_res = self._run_read(session_id, "show running-config | include hostname")
            cfg_host = re.search(r"^hostname\s+(\S+)", cfg_res.output, re.MULTILINE)
            if cfg_host:
                hostname = cfg_host.group(1)

        serial_match = re.search(
            r"(?:Processor board ID|System Serial Number)\s*[: ]+\s*([A-Z0-9-]+)",
            ver_output,
            re.IGNORECASE,
        )
        serial_number = serial_match.group(1) if serial_match else None
        uptime_seconds = _parse_cisco_uptime_seconds(ver_output)

        interfaces = self.discover_interfaces(session_id)
        mgmt_ip = self._pick_management_ip(interfaces)
        return NormalizedDeviceFacts(
            hostname=hostname,
            vendor="cisco",
            model=identity.model,
            os_version=identity.os_version,
            serial_number=serial_number,
            management_ip=mgmt_ip,
            uptime_seconds=uptime_seconds,
            raw_summary={"os_family": identity.os_family},
        )

    def discover_interfaces(self, session_id: str) -> list[DiscoveredInterface]:
        """Parse 'show ip interface brief' into normalized interfaces."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_INTERFACES)
        output = self._run_read(session_id, "show ip interface brief").output
        interfaces: list[DiscoveredInterface] = []
        line_re = re.compile(
            r"^(\S+)\s+(\d+\.\d+\.\d+\.\d+|unassigned)\s+\S+\s+\S+\s+"
            r"(up|administratively down|down)\s+(up|down)",
            re.IGNORECASE,
        )
        for raw_line in output.splitlines():
            match = line_re.match(raw_line.strip())
            if not match:
                continue
            name, ip_val, status, proto = match.groups()
            admin = "down" if "administratively" in status.lower() else "up"
            oper = "up" if proto.lower() == "up" and status.lower() == "up" else "down"
            interfaces.append(
                DiscoveredInterface(
                    name=name,
                    ip_address=None if ip_val.lower() == "unassigned" else ip_val,
                    admin_status=admin,
                    oper_status=oper,
                )
            )
        return interfaces

    def discover_vlans(self, session_id: str) -> list[DiscoveredVlan]:
        """Parse 'show vlan brief' into normalized VLAN inventory."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_VLANS)
        output = self._run_read(session_id, "show vlan brief").output
        vlans: list[DiscoveredVlan] = []
        vlan_re = re.compile(r"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|suspended)\s*(.*)$", re.I)
        for raw_line in output.splitlines():
            match = vlan_re.match(raw_line.strip())
            if not match:
                continue
            vid = int(match.group(1))
            if not (1 <= vid <= 4094):
                continue
            ports = [p.strip() for p in match.group(4).split(",") if p.strip()]
            vlans.append(
                DiscoveredVlan(
                    vlan_id=vid,
                    name=match.group(2),
                    status=match.group(3).lower(),
                    ports=ports,
                )
            )
        return vlans

    def discover_neighbors(self, session_id: str) -> list[DiscoveredNeighbor]:
        """Collect CDP and LLDP neighbor entries with protocol provenance."""
        self.ensure_operation_supported(DriverOperation.DISCOVER_NEIGHBORS)
        neighbors: list[DiscoveredNeighbor] = []
        cdp_output = self._run_read(session_id, "show cdp neighbors detail").output
        neighbors.extend(self._parse_cdp_detail(cdp_output))
        lldp_output = self._run_read(session_id, "show lldp neighbors detail").output
        neighbors.extend(self._parse_lldp_detail(lldp_output))
        return neighbors

    def get_running_config(self, session_id: str) -> str:
        """Fetch running configuration from Cisco device."""
        self.ensure_operation_supported(DriverOperation.GET_RUNNING_CONFIG)
        return self._run_read(session_id, "show running-config").output

    def validate_vendor_syntax(self, config_lines: list[str]) -> SyntaxValidationResult:
        """Guard against empty configs, destructive commands, and foreign vendor syntax."""
        self.ensure_operation_supported(DriverOperation.VALIDATE_VENDOR_SYNTAX)
        cleaned = [line.strip() for line in config_lines if line.strip()]
        if not cleaned:
            return SyntaxValidationResult(
                valid=False,
                vendor="cisco",
                errors=["Configuration payload cannot be empty"],
            )
        errors: list[str] = []
        warnings: list[str] = []
        for idx, line in enumerate(cleaned, start=1):
            lower = line.lower()
            if lower.startswith("/interface") or lower.startswith("/ip ") or lower.startswith("/"):
                errors.append(f"Line {idx}: RouterOS slash syntax '{line}' is invalid on Cisco IOS")
            elif (
                lower.startswith("config system")
                or lower.startswith("config firewall")
                or lower.startswith("set vdom")
            ):
                errors.append(f"Line {idx}: FortiOS syntax '{line}' is invalid on Cisco IOS")
            elif lower in {"reload", "write erase", "erase startup-config"}:
                warnings.append(f"Line {idx}: High-impact command '{line}' detected")
        return SyntaxValidationResult(
            valid=not errors,
            vendor="cisco",
            errors=errors,
            warnings=warnings,
        )

    def verify_state(
        self,
        session_id: str,
        *,
        expectations: dict[str, Any] | None = None,
    ) -> StateVerificationReport:
        """Verify operational interfaces and optional hostname/VLAN expectations."""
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
            if req_vlans := expectations.get("required_vlans"):
                checks_run.append("discover_vlans")
                vlans = {vlan.vlan_id for vlan in self.discover_vlans(session_id)}
                for vid in req_vlans:
                    if int(vid) not in vlans:
                        findings.append(f"Required VLAN {vid} missing on device")
        return StateVerificationReport(
            passed=not findings,
            checks_run=checks_run,
            findings=findings,
        )

    def _wrap_config_commands(self, config_lines: list[str]) -> list[str]:
        cleaned = [line.strip() for line in config_lines if line.strip()]
        if not cleaned:
            return []
        if cleaned[0].lower().startswith("conf"):
            return cleaned
        return ["configure terminal", *cleaned, "end"]

    def _post_apply_save(self, session_id: str, *, approval_token_id: str) -> None:
        self._session_manager.execute_config(
            session_id,
            ["write memory"],
            approval_token_id=approval_token_id,
        )

    @staticmethod
    def _pick_management_ip(interfaces: list[DiscoveredInterface]) -> str | None:
        preferred = [
            iface.ip_address
            for iface in interfaces
            if iface.ip_address and iface.name.lower().startswith(("vlan", "mgmt", "loopback"))
        ]
        if preferred:
            return preferred[0]
        assigned = [iface.ip_address for iface in interfaces if iface.ip_address]
        return assigned[0] if assigned else None

    @staticmethod
    def _parse_cdp_detail(output: str) -> list[DiscoveredNeighbor]:
        neighbors: list[DiscoveredNeighbor] = []
        blocks = re.split(r"-{10,}", output)
        for block in blocks:
            dev_match = re.search(r"Device ID:\s*(\S+)", block, re.IGNORECASE)
            if not dev_match:
                continue
            ip_match = re.search(r"IP(?:v4)? address:\s*(\d+\.\d+\.\d+\.\d+)", block, re.IGNORECASE)
            plat_match = re.search(r"Platform:\s*([^,\r\n]+)", block, re.IGNORECASE)
            iface_match = re.search(
                r"Interface:\s*([^,\r\n]+),\s*Port ID \(outgoing port\):\s*(\S+)",
                block,
                re.IGNORECASE,
            )
            neighbors.append(
                DiscoveredNeighbor(
                    local_interface=iface_match.group(1).strip() if iface_match else "unknown",
                    neighbor_hostname=dev_match.group(1).strip(),
                    neighbor_interface=iface_match.group(2).strip() if iface_match else None,
                    neighbor_ip=ip_match.group(1) if ip_match else None,
                    platform=plat_match.group(1).strip() if plat_match else None,
                    protocol="CDP",
                    evidence_source="show cdp neighbors detail",
                )
            )
        return neighbors

    @staticmethod
    def _parse_lldp_detail(output: str) -> list[DiscoveredNeighbor]:
        neighbors: list[DiscoveredNeighbor] = []
        blocks = re.split(r"-{10,}", output)
        for block in blocks:
            sys_match = re.search(r"System Name:\s*(\S+)", block, re.IGNORECASE)
            if not sys_match:
                continue
            local_match = re.search(r"Local Intf:\s*(\S+)", block, re.IGNORECASE)
            port_match = re.search(r"Port id:\s*(\S+)", block, re.IGNORECASE)
            ip_match = re.search(r"Management Addresses:[\s\S]*?IP:\s*(\d+\.\d+\.\d+\.\d+)", block)
            neighbors.append(
                DiscoveredNeighbor(
                    local_interface=local_match.group(1).strip() if local_match else "unknown",
                    neighbor_hostname=sys_match.group(1).strip(),
                    neighbor_interface=port_match.group(1).strip() if port_match else None,
                    neighbor_ip=ip_match.group(1) if ip_match else None,
                    protocol="LLDP",
                    evidence_source="show lldp neighbors detail",
                )
            )
        return neighbors

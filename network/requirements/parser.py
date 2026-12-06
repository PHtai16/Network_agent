"""Structured Requirement Parser, Contradiction Detector, and Missing-Info Analyzer."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from pydantic import BaseModel

from network.requirements.models import (
    ConfirmationStatus,
    ContradictionItem,
    ImportedFileContent,
    MissingInfoItem,
    RequirementItemDTO,
)


class ExtractedCandidate(BaseModel):
    """Unconfirmed inferred requirement candidate returned by RequirementParser."""

    category: str
    title: str
    payload: dict[str, Any]
    confirmation_status: ConfirmationStatus = ConfirmationStatus.INFERRED


class RequirementParser:
    """Parses network artifacts into inferred requirements and detects conflicts/gaps."""

    _VLAN_LINE_RE = re.compile(
        r"\bvlan\s+(\d{1,4})\b(?:\s*[-:]?\s*name\s+|\s*[:\-]\s*|\s+)([A-Za-z0-9_.-]+)?",
        re.IGNORECASE,
    )
    _CIDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b")
    _GW_RE = re.compile(r"(?:gateway|gw)\s*[:=]?\s*(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
    _DEVICE_LINE_RE = re.compile(
        r"(?:device|hostname)\s*[:=]?\s*([A-Za-z0-9._-]+)"
        r"(?:.*?\bvendor\s*[:=]?\s*([A-Za-z0-9-]+))?"
        r"(?:.*?\brole\s*[:=]?\s*([A-Za-z0-9_-]+))?"
        r"(?:.*?\bip\s*[:=]?\s*(\d{1,3}(?:\.\d{1,3}){3}))?",
        re.IGNORECASE,
    )
    _ROUTE_RE = re.compile(
        r"(?:ip route|route)\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|0\.0\.0\.0/0)\s+"
        r"(?:via\s+)?(\d{1,3}(?:\.\d{1,3}){3})",
        re.IGNORECASE,
    )
    _POLICY_RE = re.compile(
        r"\b(allow|permit|deny|block)\s+([A-Za-z0-9_.-]+)\s*(?:->|to)\s*"
        r"([A-Za-z0-9_.-]+)(?:\s+(?:service|port)\s*[:=]?\s*([A-Za-z0-9_/,.-]+))?",
        re.IGNORECASE,
    )

    def parse(self, content: ImportedFileContent) -> list[ExtractedCandidate]:
        """Extract structured requirement candidates marked strictly as INFERRED."""
        candidates: list[ExtractedCandidate] = []
        seen_keys: set[tuple[str, str]] = set()

        def _add(category: str, title: str, payload: dict[str, Any]) -> None:
            key = (category, f"{title}:{sorted(payload.items())}")
            if key in seen_keys:
                return
            seen_keys.add(key)
            candidates.append(
                ExtractedCandidate(
                    category=category,
                    title=title,
                    payload=payload,
                    confirmation_status=ConfirmationStatus.INFERRED,
                )
            )

        for row in content.tabular_rows:
            self._parse_table_row(row, _add)

        for raw_line in content.extracted_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            self._parse_text_line(line, _add)

        return candidates

    def _parse_table_row(
        self,
        row: dict[str, str],
        add_fn: Any,
    ) -> None:
        lower_row = {k.strip().lower(): v.strip() for k, v in row.items()}
        if vlan_str := (lower_row.get("vlan_id") or lower_row.get("vlan")):
            if vlan_str.isdigit():
                vid = int(vlan_str)
                if 1 <= vid <= 4094:
                    vname = lower_row.get("name") or lower_row.get("vlan_name") or f"VLAN_{vid}"
                    cidr = lower_row.get("subnet") or lower_row.get("cidr")
                    gw = lower_row.get("gateway") or lower_row.get("gw")
                    add_fn(
                        "vlan",
                        f"VLAN {vid} ({vname})",
                        {"vlan_id": vid, "name": vname, "cidr": cidr, "gateway": gw},
                    )
                    if cidr:
                        add_fn(
                            "subnet",
                            f"Subnet {cidr} for VLAN {vid}",
                            {"vlan_id": vid, "cidr": cidr, "gateway": gw},
                        )
        if host := (lower_row.get("hostname") or lower_row.get("device")):
            add_fn(
                "device",
                f"Device {host}",
                {
                    "hostname": host,
                    "vendor": (lower_row.get("vendor") or "unknown").lower(),
                    "role": (lower_row.get("role") or "unknown").lower(),
                    "management_ip": lower_row.get("management_ip") or lower_row.get("ip") or None,
                },
            )
        if action := (lower_row.get("action")):
            src = lower_row.get("source") or lower_row.get("src")
            dst = lower_row.get("destination") or lower_row.get("dst")
            if src and dst:
                norm_action = "allow" if action.lower() in {"allow", "permit"} else "deny"
                add_fn(
                    "firewall_policy",
                    f"Policy {norm_action.upper()} {src} -> {dst}",
                    {
                        "action": norm_action,
                        "source": src,
                        "destination": dst,
                        "service": lower_row.get("service") or "any",
                    },
                )

    def _parse_text_line(self, line: str, add_fn: Any) -> None:
        lower = line.lower()

        if vlan_match := self._VLAN_LINE_RE.search(line):
            vid = int(vlan_match.group(1))
            if 1 <= vid <= 4094:
                vname = (vlan_match.group(2) or f"VLAN_{vid}").strip()
                cidr_match = self._CIDR_RE.search(line)
                gw_match = self._GW_RE.search(line)
                cidr = cidr_match.group(1) if cidr_match else None
                gw = gw_match.group(1) if gw_match else None
                add_fn(
                    "vlan",
                    f"VLAN {vid} ({vname})",
                    {"vlan_id": vid, "name": vname, "cidr": cidr, "gateway": gw},
                )
                if cidr:
                    add_fn(
                        "subnet",
                        f"Subnet {cidr} for VLAN {vid}",
                        {"vlan_id": vid, "cidr": cidr, "gateway": gw},
                    )
        elif cidr_match := self._CIDR_RE.search(line):
            if not self._ROUTE_RE.search(line):
                cidr = cidr_match.group(1)
                gw_match = self._GW_RE.search(line)
                add_fn(
                    "subnet",
                    f"Subnet {cidr}",
                    {
                        "vlan_id": None,
                        "cidr": cidr,
                        "gateway": gw_match.group(1) if gw_match else None,
                    },
                )

        if dev_match := self._DEVICE_LINE_RE.search(line):
            hostname = dev_match.group(1)
            add_fn(
                "device",
                f"Device {hostname}",
                {
                    "hostname": hostname,
                    "vendor": (dev_match.group(2) or "unknown").lower(),
                    "role": (dev_match.group(3) or "unknown").lower(),
                    "management_ip": dev_match.group(4),
                },
            )

        if route_match := self._ROUTE_RE.search(line):
            add_fn(
                "routing",
                f"Route {route_match.group(1)} via {route_match.group(2)}",
                {"prefix": route_match.group(1), "next_hop": route_match.group(2)},
            )

        if pol_match := self._POLICY_RE.search(line):
            norm_action = "allow" if pol_match.group(1).lower() in {"allow", "permit"} else "deny"
            src = pol_match.group(2)
            dst = pol_match.group(3)
            svc = pol_match.group(4) or "any"
            add_fn(
                "firewall_policy",
                f"Policy {norm_action.upper()} {src} -> {dst}",
                {"action": norm_action, "source": src, "destination": dst, "service": svc},
            )

        if "pppoe" in lower:
            isp_vlan_match = re.search(r"isp[-_\s]*vlan\s*[:=]?\s*(\d{1,4})", lower)
            vault_match = re.search(r"vault[-_\s]*key\s*[:=]?\s*([A-Za-z0-9._-]+)", line, re.I)
            add_fn(
                "wan_pppoe",
                "WAN PPPoE Dialer Requirement",
                {
                    "isp_vlan_id": int(isp_vlan_match.group(1)) if isp_vlan_match else None,
                    "credential_vault_key": vault_match.group(1) if vault_match else None,
                },
            )

        if "camera" in lower or "nvr" in lower or "cctv" in lower:
            add_fn(
                "service_profile",
                "Camera / NVR Service Profile Requested",
                {"profile": "camera_nvr", "poe_required": "poe" in lower},
            )

    def detect_contradictions(
        self,
        items: list[RequirementItemDTO],
    ) -> list[ContradictionItem]:
        """Identify conflicting VLANs, overlapping IPv4 subnets, duplicate IPs, and policies."""
        active = [item for item in items if item.confirmation_status != ConfirmationStatus.REJECTED]
        contradictions: list[ContradictionItem] = []

        # 1. Duplicate/conflicting VLAN definitions
        vlans_by_id: dict[int, list[RequirementItemDTO]] = {}
        for item in active:
            if item.category == "vlan" and isinstance(item.payload.get("vlan_id"), int):
                vlans_by_id.setdefault(int(item.payload["vlan_id"]), []).append(item)
        for vid, group in vlans_by_id.items():
            names = {str(g.payload.get("name", "")).upper() for g in group if g.payload.get("name")}
            cidrs = {str(g.payload.get("cidr")) for g in group if g.payload.get("cidr")}
            if len(names) > 1 or len(cidrs) > 1:
                contradictions.append(
                    ContradictionItem(
                        code="CONFLICTING_VLAN_DEFINITION",
                        message=(
                            f"VLAN {vid} has conflicting definitions across requirements: "
                            f"names={sorted(names)}, cidrs={sorted(cidrs)}."
                        ),
                        requirement_ids=[g.id for g in group],
                    )
                )

        # 2. Overlapping IPv4 subnets
        parsed_nets: list[tuple[ipaddress.IPv4Network, RequirementItemDTO]] = []
        for item in active:
            if item.category == "subnet" and (cidr_val := item.payload.get("cidr")):
                try:
                    net = ipaddress.ip_network(str(cidr_val), strict=False)
                except ValueError:
                    continue
                if isinstance(net, ipaddress.IPv4Network):
                    parsed_nets.append((net, item))
        for i in range(len(parsed_nets)):
            net_a, item_a = parsed_nets[i]
            for j in range(i + 1, len(parsed_nets)):
                net_b, item_b = parsed_nets[j]
                if net_a.overlaps(net_b) and (
                    net_a != net_b or item_a.payload.get("vlan_id") != item_b.payload.get("vlan_id")
                ):
                    contradictions.append(
                        ContradictionItem(
                            code="OVERLAPPING_SUBNET",
                            message=f"IPv4 subnet {net_a} overlaps with {net_b}.",
                            requirement_ids=[item_a.id, item_b.id],
                        )
                    )

        # 3. Duplicate device management IPs
        by_ip: dict[str, list[RequirementItemDTO]] = {}
        for item in active:
            if item.category == "device" and (ip_val := item.payload.get("management_ip")):
                by_ip.setdefault(str(ip_val), []).append(item)
        for ip_val, group in by_ip.items():
            hosts = {str(g.payload.get("hostname", "")) for g in group}
            if len(hosts) > 1:
                contradictions.append(
                    ContradictionItem(
                        code="DUPLICATE_DEVICE_IP",
                        message=(
                            f"Management IP {ip_val} assigned to multiple devices: "
                            f"{sorted(hosts)}."
                        ),
                        requirement_ids=[g.id for g in group],
                    )
                )

        # 4. Contradictory firewall policies (allow vs deny same tuple)
        pol_map: dict[tuple[str, str, str], list[RequirementItemDTO]] = {}
        for item in active:
            if item.category == "firewall_policy":
                key = (
                    str(item.payload.get("source", "")).lower(),
                    str(item.payload.get("destination", "")).lower(),
                    str(item.payload.get("service", "any")).lower(),
                )
                pol_map.setdefault(key, []).append(item)
        for (src, dst, svc), group in pol_map.items():
            actions = {str(g.payload.get("action", "")).lower() for g in group}
            if len(actions) > 1:
                contradictions.append(
                    ContradictionItem(
                        code="CONFLICTING_FIREWALL_POLICY",
                        message=(
                            f"Firewall policy conflict for {src} -> {dst} ({svc}): "
                            f"actions={sorted(actions)}."
                        ),
                        requirement_ids=[g.id for g in group],
                    )
                )

        return contradictions

    def detect_missing_info(self, items: list[RequirementItemDTO]) -> list[MissingInfoItem]:
        """Flag mandatory inputs missing prior to deterministic Network Planning."""
        active = [item for item in items if item.confirmation_status != ConfirmationStatus.REJECTED]
        missing: list[MissingInfoItem] = []

        subnet_vlans = {
            int(item.payload["vlan_id"])
            for item in active
            if item.category == "subnet" and isinstance(item.payload.get("vlan_id"), int)
        }
        for item in active:
            if item.category == "vlan" and isinstance(item.payload.get("vlan_id"), int):
                vid = int(item.payload["vlan_id"])
                if not item.payload.get("cidr") and vid not in subnet_vlans:
                    missing.append(
                        MissingInfoItem(
                            code="VLAN_MISSING_SUBNET",
                            category="vlan",
                            message=f"VLAN {vid} lacks an assigned IPv4 subnet CIDR.",
                            required_for="IPAM & Gateway Allocation",
                        )
                    )
            elif item.category == "wan_pppoe":
                if not item.payload.get("isp_vlan_id"):
                    missing.append(
                        MissingInfoItem(
                            code="PPPOE_MISSING_ISP_VLAN",
                            category="wan_pppoe",
                            message=(
                                "WAN PPPoE ISP VLAN ID must be specified explicitly "
                                "(never guessed)."
                            ),
                            required_for="WAN / PPPoE Configuration",
                        )
                    )
                if not item.payload.get("credential_vault_key"):
                    missing.append(
                        MissingInfoItem(
                            code="PPPOE_MISSING_VAULT_KEY",
                            category="wan_pppoe",
                            message="WAN PPPoE Credential Vault reference key is missing.",
                            required_for="WAN / PPPoE Authentication",
                        )
                    )
            elif item.category == "device":
                if str(item.payload.get("vendor", "unknown")) == "unknown":
                    missing.append(
                        MissingInfoItem(
                            code="DEVICE_MISSING_VENDOR",
                            category="device",
                            message=(
                                f"Device '{item.payload.get('hostname')}' vendor is unspecified."
                            ),
                            required_for="Driver & Configuration Selection",
                        )
                    )
        return missing

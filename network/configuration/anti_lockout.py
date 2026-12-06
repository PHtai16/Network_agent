"""Anti-lockout analyzer detecting management-plane cut risks in dynamic CLI changes."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

LockoutSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

_VENDOR_SAFETY_MECHANISMS: dict[str, str] = {
    "cisco": (
        "Run 'reload in 10' (or 'configure terminal revert timer 5' with archive) before applying; "
        "cancel via 'reload cancel' or 'configure confirm' after SSH verification."
    ),
    "nxos": (
        "Create 'checkpoint pre-change' beforehand and revert via "
        "'rollback running-config checkpoint pre-change atomic'."
    ),
    "mikrotik": (
        "Enable Safe Mode (Ctrl+X in interactive session, max 100 actions) and save "
        "'/system/backup/save name=pre-change' beforehand."
    ),
    "fortinet": (
        "Use 'execute config-transaction start 5' (commit/abort) or 'set cfg-save revert' "
        "with cfg-revert-timeout."
    ),
    "juniper": (
        "Stage in candidate config, validate with 'commit check', and apply 'commit confirmed 5'."
    ),
    "huawei": "On VRP 8 use 'commit trial 300' and confirm with 'commit'; keep OOB on VRP 5.",
    "aruba": "Capture checkpoint and run 'checkpoint auto 5', confirming after SSH verification.",
    "ruijie": (
        "Confirm 'show cwmp configuration', save backup first, and verify OOB console access."
    ),
    "tp-link": (
        "Verify standalone vs Omada Controller ownership and maintain OOB console before edits."
    ),
    "h3c": (
        "Enable 'archive configuration' and arm 'scheduler reboot delay 10' before edits; "
        "revert via 'configuration replace file' or cancel with 'undo scheduler reboot'."
    ),
    "peplink": (
        "Download .conf via Web Admin System > Configuration before changes; "
        "check InControl 2 group policy lock to avoid cloud overwrite."
    ),
}


class LockoutWarning(BaseModel):
    """Individual high-risk CLI line flagged by AntiLockoutAnalyzer."""

    severity: LockoutSeverity
    category: str
    line_number: int
    command: str
    message: str


class AntiLockoutReport(BaseModel):
    """Aggregated anti-lockout risk report paired with vendor safety mechanism."""

    risk_level: LockoutSeverity
    warnings: list[LockoutWarning] = Field(default_factory=list)
    recommended_safety_mechanism: str
    requires_extra_caution: bool


class AntiLockoutAnalyzer:
    """Inspects candidate CLI commands for changes that can sever management reachability."""

    def analyze(
        self,
        commands: list[str],
        *,
        vendor: str = "auto",
        management_vlan: int | None = None,
    ) -> AntiLockoutReport:
        """Analyze dynamic CLI lines for management-plane, WAN, routing, or L2 lockout risk."""
        norm_vendor = (vendor or "auto").strip().lower()
        warnings: list[LockoutWarning] = []

        for idx, raw_line in enumerate(commands, start=1):
            line = raw_line.strip()
            lower = line.lower()
            if not line or line.startswith(("!", "#")):
                continue

            if "vlan-filtering=yes" in lower:
                warnings.append(
                    LockoutWarning(
                        severity="CRITICAL",
                        category="mikrotik_bridge_vlan_filtering",
                        line_number=idx,
                        command=line,
                        message=(
                            "Enabling bridge vlan-filtering=yes drops management if bridge CPU "
                            "interface or uplink port lacks proper /interface/bridge/vlan tagging."
                        ),
                    )
                )

            if re.search(
                r"\b(?:no\s+ip\s+address|ip\s+address\s+|set\s+ip\s+|/ip/address/(?:add|set|remove))",
                lower,
            ):
                warnings.append(
                    LockoutWarning(
                        severity="HIGH",
                        category="management_ip_change",
                        line_number=idx,
                        command=line,
                        message=(
                            "Modifies interface IP addressing; verify target is not active SSH "
                            "management interface without safety rollback timer."
                        ),
                    )
                )

            if self._touches_mgmt_vlan_or_trunk(lower, management_vlan):
                warnings.append(
                    LockoutWarning(
                        severity="HIGH",
                        category="trunk_or_mgmt_vlan",
                        line_number=idx,
                        command=line,
                        message=(
                            "Alters VLAN database or trunk allowed list; omitting 'add' or "
                            "management VLAN drops in-band SSH reachability."
                        ),
                    )
                )

            if re.search(r"^\s*shutdown\s*$", lower) or "disabled=yes" in lower:
                warnings.append(
                    LockoutWarning(
                        severity="HIGH",
                        category="interface_disable",
                        line_number=idx,
                        command=line,
                        message=(
                            "Disables an interface or service; verify port is not mgmt/uplink."
                        ),
                    )
                )

            if re.search(
                r"\b(?:ip\s+route\s+0\.0\.0\.0|dst-address=0\.0\.0\.0/0|set\s+dst\s+0\.0\.0\.0|"
                r"router\s+ospf|router\s+bgp|/routing/(?:ospf|bgp|rule)|config\s+router\b)",
                lower,
            ):
                warnings.append(
                    LockoutWarning(
                        severity="HIGH",
                        category="default_route_or_routing",
                        line_number=idx,
                        command=line,
                        message="Changes default gateway or dynamic routing protocol.",
                    )
                )

            if any(
                marker in lower
                for marker in (
                    "pppoe",
                    "dialer",
                    "sdwan",
                    "set mode pppoe",
                    "/interface/pppoe-client",
                )
            ):
                warnings.append(
                    LockoutWarning(
                        severity="HIGH",
                        category="wan_uplink",
                        line_number=idx,
                        command=line,
                        message="Modifies WAN / PPPoE / SD-WAN uplink parameters.",
                    )
                )

            if any(
                marker in lower
                for marker in (
                    "config firewall",
                    "/ip/firewall/",
                    "access-list",
                    "ip access-group",
                    "line vty",
                    "transport input",
                    "set allowaccess",
                    "/ip/service/",
                    "ssh server vrf",
                )
            ):
                crit_markers = (
                    "line vty",
                    "transport input",
                    "allowaccess",
                    "/ip/service/",
                )
                warnings.append(
                    LockoutWarning(
                        severity="CRITICAL" if any(k in lower for k in crit_markers) else "HIGH",
                        category="firewall_or_mgmt_access",
                        line_number=idx,
                        command=line,
                        message=(
                            "Changes firewall filter, ACL, VTY SSH, or management allowaccess."
                        ),
                    )
                )

        rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        top_level: LockoutSeverity = "LOW"
        for item in warnings:
            if rank[item.severity] > rank[top_level]:
                top_level = item.severity

        safety = _VENDOR_SAFETY_MECHANISMS.get(
            norm_vendor,
            "Capture backup running-config first and maintain console / OOB recovery path.",
        )
        return AntiLockoutReport(
            risk_level=top_level,
            warnings=warnings,
            recommended_safety_mechanism=safety,
            requires_extra_caution=top_level in {"HIGH", "CRITICAL"},
        )

    @staticmethod
    def _touches_mgmt_vlan_or_trunk(lower: str, management_vlan: int | None) -> bool:
        if management_vlan is not None and re.search(rf"\bno\s+vlan\s+{management_vlan}\b", lower):
            return True
        if "switchport trunk allowed vlan" in lower and " allowed vlan add " not in lower:
            return True
        if "vlan trunk allowed" in lower or "port trunk allow-pass" in lower:
            return True
        if management_vlan is not None and f"vlan-ids={management_vlan}" in lower:
            return True
        return False

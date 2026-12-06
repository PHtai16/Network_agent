"""Pydantic v2 models for Network Planning, IPAM, Service Profiles, and Blueprints."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field, model_validator


class DeviceRole(StrEnum):
    """Standard logical & physical infrastructure device roles."""

    CORE = "core"
    DISTRIBUTION = "distribution"
    ACCESS = "access"
    ROUTER = "router"
    FIREWALL = "firewall"
    SERVER = "server"
    ENDPOINT = "endpoint"


class DhcpPoolSpec(BaseModel):
    """DHCP address range inside a planned VLAN subnet."""

    vlan_id: int = Field(ge=1, le=4094)
    start_ip: str
    end_ip: str
    gateway_ip: str
    dns_servers: list[str] = Field(default_factory=list)
    lease_seconds: int = Field(default=86400, ge=60)


class StaticIpAssignment(BaseModel):
    """Reserved static IPv4 allocation for infrastructure or NVR/server hosts."""

    hostname: str
    ip_address: str
    vlan_id: int = Field(ge=1, le=4094)
    role: str = "endpoint"


class IpPlanEntry(BaseModel):
    """Complete IPv4 subnet calculation and allocation plan."""

    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    cidr: str
    network_address: str
    broadcast_address: str
    netmask: str
    gateway_ip: str
    usable_hosts: int
    dhcp_pool: DhcpPoolSpec | None = None
    static_assignments: list[StaticIpAssignment] = Field(default_factory=list)


class IpConflict(BaseModel):
    """Detected IPv4 subnet overlap or duplicate static/gateway IP conflict."""

    code: str
    message: str
    involved_values: list[str] = Field(default_factory=list)


class VlanPlanSpec(BaseModel):
    """Planned L2 VLAN definition."""

    vlan_id: int = Field(ge=1, le=4094)
    name: str = Field(min_length=1, max_length=128)
    purpose: str = ""
    cidr: str
    gateway_ip: str | None = None
    enable_dhcp: bool = True
    static_assignments: list[StaticIpAssignment] = Field(default_factory=list)


class DeviceRolePlan(BaseModel):
    """Expected device entry in Physical/Logical topology blueprint."""

    hostname: str
    vendor: str
    model: str = "unknown"
    os_version: str = "unknown"
    role: DeviceRole = DeviceRole.ACCESS
    management_ip: str | None = None
    uplinks: list[tuple[str, str, str]] = Field(default_factory=list)


class RoutingPlanEntry(BaseModel):
    """Planned static or dynamic routing entry."""

    prefix: str
    next_hop: str | None = None
    protocol: str = "static"
    metric: int = Field(default=1, ge=0)


class NatRuleSpec(BaseModel):
    """Source NAT / PAT egress translation specification."""

    name: str
    source_cidr: str
    outbound_interface: str
    mode: str = "masquerade"


class NormalizedPolicyRule(BaseModel):
    """Vendor-neutral firewall/ACL policy specification with verification link."""

    name: str
    source: str
    destination: str
    service: str = "any"
    action: str = Field(pattern="^(allow|deny)$")
    direction: str = Field(default="forward", pattern="^(inbound|outbound|forward)$")
    priority: int = Field(default=100, ge=1, le=65535)
    verification_test: str = ""


class WanPppoePlan(BaseModel):
    """WAN/PPPoE dialer design referencing Credential Vault with zero ISP guessing."""

    wan_interface: str
    isp_vlan_id: int | None = Field(default=None, ge=1, le=4094)
    credential_vault_key: str | None = None
    mtu: int = Field(default=1492, ge=576, le=1500)
    default_route: bool = True

    @model_validator(mode="after")
    def require_explicit_isp_params(self) -> WanPppoePlan:
        """Never invent ISP VLAN or credentials when designing PPPoE WAN."""
        if self.isp_vlan_id is None:
            raise ValueError("WAN PPPoE design requires explicit isp_vlan_id (never guessed)")
        if not self.credential_vault_key or not self.credential_vault_key.strip():
            raise ValueError(
                "WAN PPPoE design requires credential_vault_key referencing Credential Vault"
            )
        return self


class CameraNvrProfileSpec(BaseModel):
    """Structured Camera/NVR Network Service Profile covering L2/L3, PoE, policy & tests."""

    enabled: bool = True
    camera_vlan_id: int = Field(default=20, ge=1, le=4094)
    camera_cidr: str = "10.20.20.0/24"
    nvr_vlan_id: int = Field(default=21, ge=1, le=4094)
    nvr_cidr: str = "10.20.21.0/24"
    nvr_static_ip: str = "10.20.21.10"
    camera_addressing_mode: str = Field(default="dhcp", pattern="^(dhcp|static)$")
    poe_capability_inventory: dict[str, str] = Field(default_factory=dict)
    management_allowed_cidrs: list[str] = Field(default_factory=list)
    reachability_tests: list[str] = Field(
        default_factory=lambda: [
            "camera_to_nvr_rtsp_tcp_554",
            "camera_vlan_dhcp_or_static_ip_verified",
            "management_to_nvr_access_controlled",
        ]
    )


class NetworkPlanRequest(BaseModel):
    """Input specification consumed deterministically by NetworkPlanningService."""

    project_id: str
    vlans: list[VlanPlanSpec] = Field(min_length=1)
    devices: list[DeviceRolePlan] = Field(default_factory=list)
    routes: list[RoutingPlanEntry] = Field(default_factory=list)
    nat_rules: list[NatRuleSpec] = Field(default_factory=list)
    policies: list[NormalizedPolicyRule] = Field(default_factory=list)
    dns_servers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    management_cidr: str | None = None
    wan_pppoe: WanPppoePlan | None = None
    camera_nvr_profile: CameraNvrProfileSpec | None = None


class NetworkBlueprint(BaseModel):
    """Complete deterministic Expected State blueprint produced by Phase 6 Planning."""

    project_id: str
    vlans: list[VlanPlanSpec]
    ip_plans: list[IpPlanEntry]
    devices: list[DeviceRolePlan]
    routes: list[RoutingPlanEntry]
    nat_rules: list[NatRuleSpec]
    policies: list[NormalizedPolicyRule]
    dns_servers: list[str]
    management_cidr: str | None = None
    wan_pppoe: WanPppoePlan | None = None
    camera_nvr_profile: CameraNvrProfileSpec | None = None
    conflicts: list[IpConflict] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

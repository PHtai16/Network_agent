"""Pydantic v2 models for NEA Generic Driver SDK and Capability Registry."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from transports.base import TransportType


class VerificationStatus(StrEnum):
    """Project-standard verification levels for drivers and capabilities."""

    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
    IMPLEMENTED = "IMPLEMENTED"
    UNIT_VERIFIED = "UNIT_VERIFIED"
    OFFLINE_INTEGRATION_VERIFIED = "OFFLINE_INTEGRATION_VERIFIED"
    SIMULATOR_VERIFIED = "SIMULATOR_VERIFIED"
    PHYSICAL_DEVICE_VERIFIED = "PHYSICAL_DEVICE_VERIFIED"
    BLOCKED = "BLOCKED"


class DriverOperation(StrEnum):
    """Normalized atomic capabilities exposed by NEA Device Drivers."""

    IDENTIFY_DEVICE = "identify_device"
    COLLECT_FACTS = "collect_facts"
    DISCOVER_INTERFACES = "discover_interfaces"
    DISCOVER_VLANS = "discover_vlans"
    DISCOVER_NEIGHBORS = "discover_neighbors"
    GET_RUNNING_CONFIG = "get_running_config"
    VALIDATE_VENDOR_SYNTAX = "validate_vendor_syntax"
    BACKUP_CONFIG = "backup_config"
    APPLY_CONFIG = "apply_config"
    VERIFY_STATE = "verify_state"
    RESTORE_CONFIG = "restore_config"


class DeviceIdentity(BaseModel):
    """Vendor/model/OS classification result with explicit confidence score."""

    vendor: str
    model: str = "unknown"
    os_family: str = "unknown"
    os_version: str = "unknown"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    matched_signals: list[str] = Field(default_factory=list)


class NormalizedDeviceFacts(BaseModel):
    """Normalized inventory facts gathered from an authenticated device."""

    hostname: str
    vendor: str
    model: str = "unknown"
    os_version: str = "unknown"
    serial_number: str | None = None
    management_ip: str | None = None
    uptime_seconds: int | None = None
    raw_summary: dict[str, Any] = Field(default_factory=dict)


class DiscoveredInterface(BaseModel):
    """Normalized physical/logical network interface descriptor."""

    name: str
    mac_address: str | None = None
    admin_status: str = "unknown"
    oper_status: str = "unknown"
    ip_address: str | None = None
    switchport_mode: str | None = None
    description: str = ""
    speed_mbps: int | None = None


class DiscoveredVlan(BaseModel):
    """Normalized VLAN descriptor discovered from device CLI/API."""

    vlan_id: int = Field(ge=1, le=4094)
    name: str
    status: str = "active"
    ports: list[str] = Field(default_factory=list)


class DiscoveredNeighbor(BaseModel):
    """Normalized CDP/LLDP/neighbor discovery record."""

    local_interface: str
    neighbor_hostname: str
    neighbor_interface: str | None = None
    neighbor_ip: str | None = None
    platform: str | None = None
    protocol: str = "LLDP"
    evidence_source: str = ""


class SyntaxValidationResult(BaseModel):
    """Result of vendor-specific syntax precheck on proposed CLI/config lines."""

    valid: bool
    vendor: str
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DeviceCapabilityProfile(BaseModel):
    """Registered capability matrix entry for a vendor/model/firmware combination."""

    vendor: str
    model_pattern: str = "*"
    firmware_range: str = "*"
    wave: int = Field(default=1, ge=1, le=2)
    supported_protocols: list[TransportType] = Field(default_factory=list)
    supported_operations: list[DriverOperation] = Field(default_factory=list)
    unsupported_operations: list[DriverOperation] = Field(default_factory=list)
    known_limitations: list[str] = Field(default_factory=list)
    verification_status: VerificationStatus = VerificationStatus.NOT_IMPLEMENTED


class ConfigBackupArtifact(BaseModel):
    """Metadata describing an atomic configuration backup taken by a driver."""

    device_id: str
    vendor: str
    sha256: str
    size_bytes: int
    content: str
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class StateVerificationReport(BaseModel):
    """Structured state check result returned by driver.verify_state()."""

    passed: bool
    checks_run: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)

"""Device Driver Registry, Capability Registry, and Vendor Identification."""

from __future__ import annotations

import re
from collections.abc import Callable

from core.exceptions import ConflictError, NotFoundError
from drivers.base.models import (
    DeviceCapabilityProfile,
    DeviceIdentity,
    DriverOperation,
    VerificationStatus,
)
from drivers.base.sdk import BaseDeviceDriver
from transports.base import TransportType
from transports.session_manager.manager import ConnectionSessionManager

DriverBuilder = Callable[[ConnectionSessionManager, DeviceCapabilityProfile], BaseDeviceDriver]

_ALL_WAVE1_OPS: list[DriverOperation] = [
    DriverOperation.IDENTIFY_DEVICE,
    DriverOperation.COLLECT_FACTS,
    DriverOperation.DISCOVER_INTERFACES,
    DriverOperation.DISCOVER_VLANS,
    DriverOperation.DISCOVER_NEIGHBORS,
    DriverOperation.GET_RUNNING_CONFIG,
    DriverOperation.VALIDATE_VENDOR_SYNTAX,
    DriverOperation.BACKUP_CONFIG,
    DriverOperation.APPLY_CONFIG,
    DriverOperation.VERIFY_STATE,
    DriverOperation.RESTORE_CONFIG,
]


def identify_vendor_from_output(output: str) -> DeviceIdentity:
    """Classify vendor, OS family, model, and version from banner/CLI probe output."""
    text = output.strip()
    lower = text.lower()
    if not text:
        return DeviceIdentity(vendor="unknown", confidence=0.0)

    if "cisco ios" in lower or "ios-xe" in lower or "nx-os" in lower or "cisco catalyst" in lower:
        os_family = "IOS-XE" if "ios-xe" in lower else ("NX-OS" if "nx-os" in lower else "IOS")
        ver_match = re.search(r"Version\s+([0-9A-Za-z.\(\)]+)", text, re.IGNORECASE)
        model_match = re.search(
            r"Model Number\s*:\s*([A-Z0-9-]+)",
            text,
            re.IGNORECASE,
        ) or re.search(
            r"\bcisco\s+([A-Z]{1,4}[0-9][A-Z0-9-]+)",
            text,
            re.IGNORECASE,
        )
        return DeviceIdentity(
            vendor="cisco",
            model=model_match.group(1) if model_match else "unknown",
            os_family=os_family,
            os_version=ver_match.group(1) if ver_match else "unknown",
            confidence=0.95 if ver_match else 0.85,
            matched_signals=["cisco-version-signature"],
        )

    if "mikrotik" in lower or "routeros" in lower or "board-name:" in lower:
        ver_match = re.search(r"version:\s*([0-9]+\.[0-9A-Za-z.-]+)", text, re.IGNORECASE)
        board_match = re.search(r"board-name:\s*([^\r\n]+)", text, re.IGNORECASE)
        return DeviceIdentity(
            vendor="mikrotik",
            model=board_match.group(1).strip() if board_match else "unknown",
            os_family="RouterOS",
            os_version=ver_match.group(1) if ver_match else "unknown",
            confidence=0.95 if ver_match or board_match else 0.8,
            matched_signals=["mikrotik-routeros-signature"],
        )

    if "fortigate" in lower or "fortios" in lower or "fortinet" in lower:
        ver_match = re.search(
            r"Version:\s*FortiGate-[A-Za-z0-9_-]+\s+(v[0-9.]+,build[0-9]+)",
            text,
            re.IGNORECASE,
        )
        model_match = re.search(r"FortiGate-([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        if not ver_match:
            ver_match = re.search(r"(v[0-9]+\.[0-9]+\.[0-9]+)", text, re.IGNORECASE)
        return DeviceIdentity(
            vendor="fortinet",
            model=f"FortiGate-{model_match.group(1)}" if model_match else "FortiGate",
            os_family="FortiOS",
            os_version=ver_match.group(1) if ver_match else "unknown",
            confidence=0.95 if model_match else 0.85,
            matched_signals=["fortios-status-signature"],
        )

    if "juniper" in lower or "junos" in lower:
        return DeviceIdentity(
            vendor="juniper",
            os_family="Junos",
            confidence=0.75,
            matched_signals=["junos-banner"],
        )
    if "huawei" in lower or "vrp" in lower:
        return DeviceIdentity(
            vendor="huawei",
            os_family="VRP",
            confidence=0.75,
            matched_signals=["huawei-vrp-banner"],
        )
    if "aruba" in lower or "arubaos" in lower:
        return DeviceIdentity(
            vendor="aruba",
            os_family="ArubaOS",
            confidence=0.75,
            matched_signals=["aruba-banner"],
        )
    if "ruijie" in lower:
        return DeviceIdentity(
            vendor="ruijie",
            os_family="RGOS",
            confidence=0.75,
            matched_signals=["ruijie-banner"],
        )
    if "tp-link" in lower or "omada" in lower or "jetstream" in lower:
        return DeviceIdentity(
            vendor="tp-link",
            os_family="TP-Link",
            confidence=0.75,
            matched_signals=["tplink-banner"],
        )
    if "h3c" in lower or "comware" in lower:
        return DeviceIdentity(
            vendor="h3c",
            os_family="Comware",
            confidence=0.75,
            matched_signals=["h3c-comware-banner"],
        )
    if "peplink" in lower or "pepwave" in lower:
        return DeviceIdentity(
            vendor="peplink",
            os_family="Firmware 8",
            confidence=0.75,
            matched_signals=["peplink-banner"],
        )
    return DeviceIdentity(vendor="unknown", confidence=0.0)


class CapabilityRegistry:
    """Stores vendor/model/firmware capability profiles and honest verification state."""

    def __init__(self) -> None:
        self._profiles: dict[str, list[DeviceCapabilityProfile]] = {}

    def register(self, profile: DeviceCapabilityProfile) -> None:
        """Register capability profile keyed by normalized lowercase vendor."""
        key = profile.vendor.strip().lower()
        entries = self._profiles.setdefault(key, [])
        for idx, existing in enumerate(entries):
            if (
                existing.model_pattern == profile.model_pattern
                and existing.firmware_range == profile.firmware_range
            ):
                entries[idx] = profile
                return
        entries.append(profile)

    def resolve(
        self,
        vendor: str,
        *,
        model: str | None = None,
    ) -> DeviceCapabilityProfile:
        """Resolve best capability profile matching vendor and optional model."""
        key = vendor.strip().lower()
        candidates = self._profiles.get(key)
        if not candidates:
            raise NotFoundError(f"No capability profile registered for vendor '{vendor}'")
        if model:
            for item in candidates:
                if item.model_pattern != "*" and item.model_pattern.lower() in model.lower():
                    return item
        return candidates[0]

    def list_all(self) -> list[DeviceCapabilityProfile]:
        """Return every registered capability profile sorted by wave then vendor."""
        all_items = [item for items in self._profiles.values() for item in items]
        return sorted(all_items, key=lambda p: (p.wave, p.vendor, p.model_pattern))


class DriverRegistry:
    """Registry instantiating vendor drivers bound to declared capability profiles."""

    def __init__(self, capability_registry: CapabilityRegistry) -> None:
        self._capabilities = capability_registry
        self._builders: dict[str, DriverBuilder] = {}

    def register_driver(
        self,
        vendor: str,
        builder: DriverBuilder,
        *,
        overwrite: bool = False,
    ) -> None:
        """Bind a concrete BaseDeviceDriver factory to a normalized vendor key."""
        key = vendor.strip().lower()
        if key in self._builders and not overwrite:
            raise ConflictError(f"Driver already registered for vendor '{key}'")
        self._builders[key] = builder

    def has_driver(self, vendor: str) -> bool:
        """Return True if an executable driver implementation exists for vendor."""
        return vendor.strip().lower() in self._builders

    def get_driver(
        self,
        vendor: str,
        *,
        session_manager: ConnectionSessionManager,
        model: str | None = None,
    ) -> BaseDeviceDriver:
        """Instantiate vendor driver configured with resolved capability profile."""
        key = vendor.strip().lower()
        builder = self._builders.get(key)
        profile = self._capabilities.resolve(key, model=model)
        if builder is None:
            raise NotFoundError(
                f"Driver implementation for vendor '{vendor}' is not yet available "
                f"(status={profile.verification_status.value})"
            )
        return builder(session_manager, profile)

    def list_registered_vendors(self) -> list[str]:
        """Return sorted vendor keys having executable driver implementations."""
        return sorted(self._builders.keys())


def build_default_registries() -> tuple[DriverRegistry, CapabilityRegistry]:
    """Create and populate Wave 1 drivers + Wave 2 non-fabricated placeholder profiles."""
    from drivers.cisco.driver import CiscoDriver
    from drivers.fortinet.driver import FortinetDriver
    from drivers.mikrotik.driver import MikroTikDriver

    cap_reg = CapabilityRegistry()
    cap_reg.register(
        DeviceCapabilityProfile(
            vendor="cisco",
            model_pattern="*",
            firmware_range="IOS 15.x / IOS-XE 16.x-17.x / NX-OS",
            wave=1,
            supported_protocols=[TransportType.SERIAL, TransportType.SSH, TransportType.RESTCONF],
            supported_operations=list(_ALL_WAVE1_OPS),
            unsupported_operations=[],
            known_limitations=[
                "Simulator and physical device validation remain pending hardware/GNS3 access"
            ],
            verification_status=VerificationStatus.OFFLINE_INTEGRATION_VERIFIED,
        )
    )
    cap_reg.register(
        DeviceCapabilityProfile(
            vendor="mikrotik",
            model_pattern="*",
            firmware_range="RouterOS 6.x / 7.x",
            wave=1,
            supported_protocols=[
                TransportType.SERIAL,
                TransportType.SSH,
                TransportType.VENDOR_API,
            ],
            supported_operations=list(_ALL_WAVE1_OPS),
            unsupported_operations=[],
            known_limitations=[
                "Bridge VLAN filtering behavior differs between RouterOS v6 and v7; "
                "physical device test pending"
            ],
            verification_status=VerificationStatus.OFFLINE_INTEGRATION_VERIFIED,
        )
    )
    cap_reg.register(
        DeviceCapabilityProfile(
            vendor="fortinet",
            model_pattern="FortiGate",
            firmware_range="FortiOS 7.0 - 7.4",
            wave=1,
            supported_protocols=[
                TransportType.SERIAL,
                TransportType.SSH,
                TransportType.VENDOR_API,
            ],
            supported_operations=list(_ALL_WAVE1_OPS),
            unsupported_operations=[],
            known_limitations=[
                "VDOM multi-tenant contexts require explicit global/vdom context selection; "
                "physical device test pending"
            ],
            verification_status=VerificationStatus.OFFLINE_INTEGRATION_VERIFIED,
        )
    )

    wave2_notes: dict[str, tuple[str, list[TransportType]]] = {
        "tp-link": ("Omada / JetStream Wave 2 placeholder", [TransportType.SSH]),
        "juniper": (
            "Junos commit-confirm Wave 2 placeholder",
            [TransportType.SSH, TransportType.NETCONF],
        ),
        "huawei": ("VRP Wave 2 placeholder", [TransportType.SSH, TransportType.NETCONF]),
        "ruijie": ("RGOS Wave 2 placeholder", [TransportType.SERIAL, TransportType.SSH]),
        "aruba": ("ArubaOS Wave 2 placeholder", [TransportType.SSH, TransportType.RESTCONF]),
        "h3c": (
            "Comware V7/V9 Wave 2 placeholder",
            [TransportType.SERIAL, TransportType.SSH, TransportType.NETCONF],
        ),
        "peplink": (
            "Balance/MAX read-only SSH (port 8822) & IC2 API Wave 2 placeholder",
            [TransportType.SSH, TransportType.VENDOR_API],
        ),
    }
    for vendor_key, (note, protos) in wave2_notes.items():
        cap_reg.register(
            DeviceCapabilityProfile(
                vendor=vendor_key,
                model_pattern="*",
                firmware_range="Wave 2 TBD",
                wave=2,
                supported_protocols=protos,
                supported_operations=[],
                unsupported_operations=list(_ALL_WAVE1_OPS),
                known_limitations=[note, "Scheduled for Wave 2 implementation (Phase 10-14)"],
                verification_status=VerificationStatus.NOT_IMPLEMENTED,
            )
        )

    drv_reg = DriverRegistry(cap_reg)
    drv_reg.register_driver(
        "cisco",
        lambda sm, prof: CiscoDriver(session_manager=sm, capability_profile=prof),
    )
    drv_reg.register_driver(
        "mikrotik",
        lambda sm, prof: MikroTikDriver(session_manager=sm, capability_profile=prof),
    )
    drv_reg.register_driver(
        "fortinet",
        lambda sm, prof: FortinetDriver(session_manager=sm, capability_profile=prof),
    )
    return drv_reg, cap_reg

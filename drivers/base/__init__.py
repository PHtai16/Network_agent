"""Base Generic Driver SDK contracts, models, and registries."""

from drivers.base.models import (
    DeviceCapabilityProfile,
    DeviceIdentity,
    DiscoveredInterface,
    DiscoveredNeighbor,
    DiscoveredVlan,
    DriverOperation,
    NormalizedDeviceFacts,
    SyntaxValidationResult,
    VerificationStatus,
)
from drivers.base.registry import (
    CapabilityRegistry,
    DriverRegistry,
    build_default_registries,
    identify_vendor_from_output,
)
from drivers.base.sdk import BaseDeviceDriver

__all__ = [
    "BaseDeviceDriver",
    "CapabilityRegistry",
    "DeviceCapabilityProfile",
    "DeviceIdentity",
    "DiscoveredInterface",
    "DiscoveredNeighbor",
    "DiscoveredVlan",
    "DriverOperation",
    "DriverRegistry",
    "NormalizedDeviceFacts",
    "SyntaxValidationResult",
    "VerificationStatus",
    "build_default_registries",
    "identify_vendor_from_output",
]

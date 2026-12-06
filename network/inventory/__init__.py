"""Device Inventory management package."""

from network.inventory.service import (
    DeviceDTO,
    DeviceRegistrationRequest,
    DiscoveryState,
    InventoryService,
    TopologyEdgeDTO,
    TopologyNodeDTO,
)

__all__ = [
    "DeviceDTO",
    "DeviceRegistrationRequest",
    "DiscoveryState",
    "InventoryService",
    "TopologyEdgeDTO",
    "TopologyNodeDTO",
]

"""Layer 4 external MCP Client Adapter with fallback to internal NEA Device Drivers."""

from integrations.mcp_client.adapter import (
    ExternalMCPCaller,
    MCPBridgeResult,
    MCPClientAdapter,
    MCPClientConfig,
)

__all__ = [
    "ExternalMCPCaller",
    "MCPBridgeResult",
    "MCPClientAdapter",
    "MCPClientConfig",
]

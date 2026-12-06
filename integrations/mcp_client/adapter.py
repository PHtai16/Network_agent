"""Layer 4 MCP Client Adapter separated from Layer 2 MCP Server, with internal driver fallback."""

from __future__ import annotations

import logging
from typing import Any, Protocol

from pydantic import BaseModel, Field

from core.exceptions import AuthorizationError
from drivers.base.registry import DriverRegistry
from security.redaction.redactor import SecretRedactor
from transports.base import ConnectionConfig, DeviceTransport
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger("nea.integrations.mcp_client")


class ExternalMCPCaller(Protocol):
    """Protocol for pluggable external MCP transport clients used by Layer 4."""

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Invoke an external MCP server tool and return structured JSON output."""


class MCPClientConfig(BaseModel):
    """Configuration for connecting NEA (Layer 4) to an optional external MCP server."""

    server_name: str = "external-mcp"
    enabled: bool = False
    timeout_seconds: float = Field(default=10.0, ge=0.1, le=120.0)
    allowed_read_only_tools: tuple[str, ...] = (
        "collect_facts",
        "identify_device",
        "discover_interfaces",
        "discover_neighbors",
    )


class MCPBridgeResult(BaseModel):
    """Structured result tagging whether external MCP or internal driver fallback answered."""

    source: str  # "external_mcp" | "internal_driver_fallback"
    fallback_used: bool = False
    fallback_reason: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class MCPClientAdapter:
    """Layer 4 bridge invoking external MCP read-only tools with internal driver fallback."""

    def __init__(
        self,
        *,
        config: MCPClientConfig,
        driver_registry: DriverRegistry,
        session_manager: ConnectionSessionManager,
        external_client: ExternalMCPCaller | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._config = config
        self._drivers = driver_registry
        self._session_manager = session_manager
        self._external = external_client
        self._redactor = redactor

    def collect_device_facts(
        self,
        *,
        vendor: str,
        device_id: str,
        connection_config: ConnectionConfig,
        project_id: str | None = None,
        secret: str | None = None,
        enable_secret: str | None = None,
        transport: DeviceTransport | None = None,
    ) -> MCPBridgeResult:
        """Collect normalized device facts via external MCP, falling back to internal driver."""
        if "collect_facts" not in self._config.allowed_read_only_tools:
            raise AuthorizationError("MCP Client Adapter forbids non-whitelisted tool")

        if self._config.enabled and self._external is not None:
            try:
                raw = self._external.call_tool(
                    "collect_facts",
                    {
                        "vendor": vendor,
                        "device_id": device_id,
                        "host": connection_config.host,
                    },
                )
                if not isinstance(raw, dict) or not raw:
                    raise ValueError("External MCP returned empty or non-dict facts payload")
                safe_data = self._redactor.redact_mapping(raw) if self._redactor else raw
                return MCPBridgeResult(
                    source="external_mcp",
                    fallback_used=False,
                    data=safe_data,
                )
            except Exception as exc:  # noqa: BLE001
                reason = f"{type(exc).__name__}: {exc}"
                logger.warning(
                    "External MCP call failed; falling back to internal NEA driver",
                    extra={
                        "context": {
                            "server": self._config.server_name,
                            "vendor": vendor,
                            "device_id": device_id,
                            "reason": reason,
                        }
                    },
                )
                return self._fallback_collect_facts(
                    vendor=vendor,
                    device_id=device_id,
                    connection_config=connection_config,
                    project_id=project_id,
                    secret=secret,
                    enable_secret=enable_secret,
                    transport=transport,
                    fallback_reason=reason,
                )

        reason = "External MCP disabled or client not configured"
        return self._fallback_collect_facts(
            vendor=vendor,
            device_id=device_id,
            connection_config=connection_config,
            project_id=project_id,
            secret=secret,
            enable_secret=enable_secret,
            transport=transport,
            fallback_reason=reason,
        )

    def _fallback_collect_facts(
        self,
        *,
        vendor: str,
        device_id: str,
        connection_config: ConnectionConfig,
        project_id: str | None,
        secret: str | None,
        enable_secret: str | None,
        transport: DeviceTransport | None,
        fallback_reason: str,
    ) -> MCPBridgeResult:
        driver = self._drivers.get_driver(vendor, session_manager=self._session_manager)
        session = driver.connect(
            device_id=device_id,
            config=connection_config,
            project_id=project_id,
            secret=secret,
            enable_secret=enable_secret,
            transport=transport,
        )
        try:
            facts = driver.collect_facts(session.session_id)
            payload = facts.model_dump(mode="json")
            safe_data = self._redactor.redact_mapping(payload) if self._redactor else payload
            return MCPBridgeResult(
                source="internal_driver_fallback",
                fallback_used=True,
                fallback_reason=fallback_reason,
                data=safe_data,
            )
        finally:
            driver.disconnect(session.session_id)

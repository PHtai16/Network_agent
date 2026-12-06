"""Base transport contracts, models, and retry helpers for NEA."""

from __future__ import annotations

import time
from collections.abc import Callable
from enum import StrEnum
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, Field, model_validator

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError, ValidationError

T = TypeVar("T")


class TransportType(StrEnum):
    """Supported device transport protocols."""

    SERIAL = "serial"
    SSH = "ssh"
    NETCONF = "netconf"
    RESTCONF = "restconf"
    VENDOR_API = "vendor_api"


class ConnectionState(StrEnum):
    """Lifecycle states of a transport connection."""

    DISCONNECTED = "DISCONNECTED"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    RECONNECTING = "RECONNECTING"
    ERROR = "ERROR"


class RetryPolicy(BaseModel):
    """Exponential backoff policy for transient transport operations."""

    max_attempts: int = Field(default=3, ge=1, le=10)
    initial_delay_seconds: float = Field(default=0.2, ge=0.0, le=30.0)
    backoff_multiplier: float = Field(default=2.0, ge=1.0, le=5.0)
    max_delay_seconds: float = Field(default=5.0, ge=0.0, le=60.0)


class ConnectionConfig(BaseModel):
    """Validated transport connection specification."""

    transport_type: TransportType
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    serial_port: str | None = None
    baud_rate: int = Field(default=9600, ge=300, le=921600)
    username: str | None = None
    credential_id: str | None = None
    timeout_seconds: float = Field(default=10.0, gt=0.1, le=300.0)
    retry_policy: RetryPolicy = Field(default_factory=RetryPolicy)
    verify_tls: bool = True
    device_type_hint: str | None = None
    allow_legacy_ssh: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_target_fields(self) -> ConnectionConfig:
        """Ensure target addressing matches the chosen transport protocol."""
        match self.transport_type:
            case TransportType.SERIAL:
                if not self.serial_port or not self.serial_port.strip():
                    raise ValueError("serial_port is required for SERIAL transport")
                self.serial_port = self.serial_port.strip().upper()
            case _:
                if not self.host or not self.host.strip():
                    raise ValueError(f"host is required for {self.transport_type.value} transport")
                self.host = self.host.strip()
        return self

    @property
    def target_key(self) -> str:
        """Return canonical lock identifier for the configured endpoint."""
        if self.transport_type == TransportType.SERIAL:
            return f"serial:{self.serial_port}"
        port = self.port or default_port_for_transport(self.transport_type)
        return f"{self.transport_type.value}:{self.host}:{port}"


def default_port_for_transport(transport_type: TransportType) -> int:
    """Return standard TCP port for network transport types."""
    match transport_type:
        case TransportType.SSH:
            return 22
        case TransportType.NETCONF:
            return 830
        case TransportType.RESTCONF | TransportType.VENDOR_API:
            return 443
        case TransportType.SERIAL:
            return 0


VENDOR_DEFAULT_BAUD_RATES: dict[str, int] = {
    "cisco": 9600,
    "ios": 9600,
    "ios-xe": 9600,
    "nxos": 9600,
    "nx-os": 9600,
    "cisco-asa": 9600,
    "cisco-s300": 9600,
    "cisco-cbs": 9600,
    "cisco-wlc": 9600,
    "mikrotik": 115200,
    "routeros": 115200,
    "mikrotik-chr": 9600,
    "fortinet": 9600,
    "fortios": 9600,
    "fortigate": 9600,
    "juniper": 9600,
    "junos": 9600,
    "huawei": 9600,
    "vrp": 9600,
    "h3c": 9600,
    "comware": 9600,
    "comware-v5": 9600,
    "comware-v7": 9600,
    "comware-v9": 9600,
    "aruba": 115200,
    "aruba-cx": 115200,
    "aos-cx": 115200,
    "aruba-s": 9600,
    "aos-s": 9600,
    "hp-procurve": 9600,
    "procurve": 9600,
    "ruijie": 9600,
    "rgos": 9600,
    "tp-link": 38400,
    "tplink": 38400,
    "jetstream": 38400,
    "omada": 38400,
    "peplink": 115200,
    "pepwave": 115200,
}


def default_baud_rate_for_vendor(
    vendor: str | None,
    *,
    os_family: str | None = None,
    model: str | None = None,
) -> int:
    """Return typical vendor console baud rate while honoring OS/model hints."""
    norm_vendor = (vendor or "auto").strip().lower().replace("_", "-")
    hint = f"{os_family or ''} {model or ''}".lower()
    if norm_vendor in {"mikrotik", "routeros"} and ("chr" in hint or "x86" in hint):
        return 9600
    if any(tok in hint for tok in ("aos-s", "procurve", "2930", "2530", "3810")):
        return 9600
    if any(tok in hint for tok in ("aos-cx", "6100", "6200", "6300")):
        return 115200
    return VENDOR_DEFAULT_BAUD_RATES.get(norm_vendor, 9600)


def default_ssh_port_for_vendor(vendor: str | None) -> int:
    """Return default SSH port for a vendor (8822 for Peplink, 22 otherwise)."""
    norm = (vendor or "").strip().lower().replace("_", "-")
    if norm in {"peplink", "pepwave"}:
        return 8822
    return 22


class CommandResult(BaseModel):
    """Structured result from a transport command execution."""

    command: str
    output: str
    success: bool = True
    exit_code: int = 0
    duration_ms: float = Field(default=0.0, ge=0.0)
    transport_type: TransportType
    metadata: dict[str, Any] = Field(default_factory=dict)


class DeviceTransport(Protocol):
    """Protocol implemented by all NEA transport connectors."""

    config: ConnectionConfig
    state: ConnectionState

    @property
    def transport_type(self) -> TransportType:
        """Return protocol type implemented by this transport."""

    @property
    def target_key(self) -> str:
        """Return canonical target endpoint key."""

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Open connection to the target endpoint."""

    def disconnect(self) -> None:
        """Close connection cleanly."""

    def is_connected(self) -> bool:
        """Return True if transport currently holds an active session."""

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Execute a single operational or read-only command."""

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Execute approved configuration commands on the transport."""


def run_with_retry(
    operation: Callable[[], T],
    policy: RetryPolicy,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Execute an I/O callable with exponential backoff on transient failures.

    Authentication and validation failures are never retried to prevent account lockout.
    """
    delay = policy.initial_delay_seconds
    last_error: Exception | None = None
    for attempt in range(1, policy.max_attempts + 1):
        try:
            return operation()
        except (AuthenticationError, ValidationError):
            raise
        except (ConnectionError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt >= policy.max_attempts:
                break
            if delay > 0:
                sleep_fn(delay)
            delay = min(delay * policy.backoff_multiplier, policy.max_delay_seconds)
    assert last_error is not None
    if isinstance(last_error, (ConnectionError, TimeoutError)):
        raise last_error
    raise ConnectionError(f"Transport operation failed: {last_error}") from last_error

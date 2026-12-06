"""SSH transport implementation with backoff retry and non-retryable auth errors."""

from __future__ import annotations

import importlib
import logging
import time
from collections.abc import Callable
from typing import Any, Protocol

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError, ValidationError
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    TransportType,
    run_with_retry,
)

logger = logging.getLogger("nea.transports.ssh")

NETMIKO_DEVICE_TYPES: dict[str, str] = {
    "cisco": "cisco_ios",
    "ios": "cisco_ios",
    "ios-xe": "cisco_xe",
    "nxos": "cisco_nxos",
    "nx-os": "cisco_nxos",
    "cisco-asa": "cisco_asa",
    "asa": "cisco_asa",
    "cisco-s300": "cisco_s300",
    "cisco-cbs": "cisco_s300",
    "sg300": "cisco_s300",
    "cbs": "cisco_s300",
    "cisco-wlc": "cisco_wlc",
    "aireos": "cisco_wlc",
    "mikrotik": "mikrotik_routeros",
    "routeros": "mikrotik_routeros",
    "fortinet": "fortinet",
    "fortios": "fortinet",
    "juniper": "juniper_junos",
    "junos": "juniper_junos",
    "huawei": "huawei",
    "vrp": "huawei",
    "h3c": "hp_comware",
    "comware": "hp_comware",
    "comware-v5": "hp_comware",
    "comware-v7": "hp_comware",
    "comware-v9": "hp_comware",
    "aruba": "aruba_aoscx",
    "aos-cx": "aruba_aoscx",
    "aruba-s": "aruba_os",
    "aos-s": "aruba_os",
    "hp-procurve": "hp_procurve",
    "procurve": "hp_procurve",
    "ruijie": "ruijie_os",
    "rgos": "ruijie_os",
    "tp-link": "tplink_jetstream",
    "tplink": "tplink_jetstream",
    "peplink": "generic",
    "pepwave": "generic",
}


def resolve_netmiko_device_type(vendor_or_hint: str | None) -> str:
    """Resolve NEA vendor/OS hint to an explicit Netmiko device_type string."""
    cleaned = (vendor_or_hint or "").strip().lower()
    if not cleaned or cleaned in {"auto", "unknown"}:
        return "autodetect"
    normalized = cleaned.replace("_", "-")
    if normalized in NETMIKO_DEVICE_TYPES:
        return NETMIKO_DEVICE_TYPES[normalized]
    return cleaned


class SshBackend(Protocol):
    """Protocol for pluggable SSH client backends (Netmiko, Paramiko, or mock)."""

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        enable_secret: str | None,
        device_type: str,
        timeout_seconds: float,
    ) -> None:
        """Establish SSH connection to remote device."""

    def disconnect(self) -> None:
        """Close the active SSH connection."""

    def is_connected(self) -> bool:
        """Return True if the SSH session is active."""

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        """Run an operational CLI command and return textual output."""

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        """Apply ordered CLI configuration commands and return CLI transcript."""


class NetmikoSshBackend:
    """Lazy Netmiko SSH backend with exception normalization."""

    def __init__(self) -> None:
        self._conn: Any = None

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        enable_secret: str | None,
        device_type: str,
        timeout_seconds: float,
        allow_legacy_ssh: bool = False,
    ) -> None:
        """Connect via netmiko.ConnectHandler."""
        try:
            netmiko = importlib.import_module("netmiko")
        except ImportError as exc:
            raise ConnectionError(
                "Netmiko package is required for live SSH sessions. "
                "Install 'netmiko' or inject an SshBackend."
            ) from exc
        auth_exc_cls = getattr(netmiko, "NetmikoAuthenticationException", Exception)
        timeout_exc_cls = getattr(netmiko, "NetmikoTimeoutException", Exception)
        conn_kwargs: dict[str, Any] = {
            "device_type": resolve_netmiko_device_type(device_type),
            "host": host,
            "port": port,
            "username": username,
            "password": secret or "",
            "secret": enable_secret or "",
            "conn_timeout": int(max(timeout_seconds, 1)),
            "auth_timeout": int(max(timeout_seconds, 1)),
            "banner_timeout": int(max(timeout_seconds, 5)),
        }
        if allow_legacy_ssh:
            logger.warning(
                "Opt-in legacy SSH enabled; disabling SHA-2 RSA pubkeys "
                "(paramiko 5.1 omits removed SHA-1 KEX, use Serial or jump host for IOS 12.x)",
                extra={"context": {"host": host, "port": port, "device_type": device_type}},
            )
            conn_kwargs["disabled_algorithms"] = {
                "pubkeys": ["rsa-sha2-512", "rsa-sha2-256"],
            }
        try:
            self._conn = netmiko.ConnectHandler(**conn_kwargs)
            if enable_secret and hasattr(self._conn, "enable"):
                self._conn.enable()
        except auth_exc_cls as exc:
            raise AuthenticationError(f"SSH authentication failed for {host}:{port}") from exc
        except timeout_exc_cls as exc:
            raise TimeoutError(f"SSH connection timed out for {host}:{port}") from exc
        except Exception as exc:
            raise ConnectionError(f"SSH connection failed for {host}:{port}: {exc}") from exc

    def disconnect(self) -> None:
        """Disconnect Netmiko handler cleanly."""
        if self._conn is not None:
            try:
                self._conn.disconnect()
            finally:
                self._conn = None

    def is_connected(self) -> bool:
        """Check whether Netmiko connection handle is alive."""
        if self._conn is None:
            return False
        if hasattr(self._conn, "is_alive"):
            return bool(self._conn.is_alive())
        return True

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        """Send a single show/diagnostic command through Netmiko."""
        if not self.is_connected():
            raise ConnectionError("SSH backend is not connected")
        return str(self._conn.send_command(command, read_timeout=timeout_seconds))

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        """Send configuration commands through Netmiko."""
        if not self.is_connected():
            raise ConnectionError("SSH backend is not connected")
        return str(self._conn.send_config_set(commands, read_timeout=timeout_seconds))

    def write_raw(self, data: str) -> None:
        """Write raw characters directly to an active Netmiko interactive channel."""
        if not self.is_connected():
            raise ConnectionError("SSH backend is not connected")
        self._conn.write_channel(data)

    def read_channel_nonblocking(self) -> str:
        """Read currently buffered channel output without blocking indefinitely."""
        if not self.is_connected():
            raise ConnectionError("SSH backend is not connected")
        return str(self._conn.read_channel())


class SshTransport:
    """High-level SSH device transport implementing NEA DeviceTransport contract."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        backend: SshBackend | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if config.transport_type != TransportType.SSH or not config.host:
            raise ValidationError("SshTransport requires TransportType.SSH and host")
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._backend: SshBackend = backend or NetmikoSshBackend()
        self._sleep = sleep_fn

    @property
    def transport_type(self) -> TransportType:
        """Return TransportType.SSH."""
        return TransportType.SSH

    @property
    def target_key(self) -> str:
        """Return canonical SSH target endpoint key."""
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Open SSH transport with retry for transient errors only."""
        self.state = ConnectionState.CONNECTING
        host = self.config.host or ""
        port = self.config.port or 22
        username = self.config.username or ""
        device_type = resolve_netmiko_device_type(self.config.device_type_hint)

        def _do_connect() -> None:
            kwargs: dict[str, Any] = {
                "host": host,
                "port": port,
                "username": username,
                "secret": secret,
                "enable_secret": enable_secret,
                "device_type": device_type,
                "timeout_seconds": self.config.timeout_seconds,
            }
            if self.config.allow_legacy_ssh:
                kwargs["allow_legacy_ssh"] = True
            self._backend.connect(**kwargs)

        try:
            run_with_retry(_do_connect, self.config.retry_policy, sleep_fn=self._sleep)
            self.state = ConnectionState.CONNECTED
        except Exception:
            self.state = ConnectionState.ERROR
            raise

    def disconnect(self) -> None:
        """Close the SSH connection."""
        try:
            self._backend.disconnect()
        finally:
            self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        """Return True if SSH transport and backend are active."""
        return self.state == ConnectionState.CONNECTED and self._backend.is_connected()

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Execute an operational SSH command with transient retry."""
        if not self.is_connected():
            raise ConnectionError(f"SSH transport {self.target_key} is not connected")
        if not command.strip():
            raise ValidationError("Command must not be empty")
        timeout = timeout_seconds or self.config.timeout_seconds
        started = time.perf_counter()
        output = run_with_retry(
            lambda: self._backend.send_command(command, timeout_seconds=timeout),
            self.config.retry_policy,
            sleep_fn=self._sleep,
        )
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return CommandResult(
            command=command,
            output=output,
            success=True,
            exit_code=0,
            duration_ms=round(elapsed_ms, 2),
            transport_type=TransportType.SSH,
            metadata={"host": self.config.host, "port": self.config.port or 22},
        )

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Execute approved configuration lines over SSH without blind retry."""
        if not self.is_connected():
            raise ConnectionError(f"SSH transport {self.target_key} is not connected")
        if not commands:
            raise ValidationError("commands must not be empty")
        timeout = timeout_seconds or self.config.timeout_seconds
        started = time.perf_counter()
        output = self._backend.send_config_set(commands, timeout_seconds=timeout)
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return [
            CommandResult(
                command="; ".join(commands),
                output=output,
                success=True,
                exit_code=0,
                duration_ms=round(elapsed_ms, 2),
                transport_type=TransportType.SSH,
                metadata={"command_count": len(commands)},
            )
        ]

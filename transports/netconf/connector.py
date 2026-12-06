"""NETCONF XML-RPC transport implementation."""

from __future__ import annotations

import importlib
import time
from typing import Any, Protocol

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError, ValidationError
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    TransportType,
    run_with_retry,
)


class NetconfBackend(Protocol):
    """Protocol for NETCONF client backends (ncclient or mock)."""

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        timeout_seconds: float,
        hostkey_verify: bool,
    ) -> None:
        """Open NETCONF session over SSH."""

    def close(self) -> None:
        """Close NETCONF session."""

    def is_connected(self) -> bool:
        """Return True when session is open."""

    def get_config(self, source: str = "running", filter_xml: str | None = None) -> str:
        """Retrieve XML configuration datastore."""

    def edit_config(self, target: str, config_xml: str) -> str:
        """Apply XML edit-config RPC payload."""


class NcclientBackend:
    """Lazy ncclient NETCONF backend."""

    def __init__(self) -> None:
        self._manager: Any = None

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        timeout_seconds: float,
        hostkey_verify: bool,
    ) -> None:
        """Open ncclient manager connection."""
        try:
            manager_mod = importlib.import_module("ncclient.manager")
            ncclient_exc = importlib.import_module("ncclient.transport.errors")
        except ImportError as exc:
            raise ConnectionError(
                "ncclient package is required for live NETCONF sessions. "
                "Install 'ncclient' or inject a NetconfBackend."
            ) from exc
        auth_cls = getattr(ncclient_exc, "AuthenticationError", Exception)
        try:
            self._manager = manager_mod.connect(
                host=host,
                port=port,
                username=username,
                password=secret or "",
                timeout=int(max(timeout_seconds, 1)),
                hostkey_verify=hostkey_verify,
            )
        except auth_cls as exc:
            raise AuthenticationError(f"NETCONF auth failed for {host}:{port}") from exc
        except TimeoutError:
            raise
        except Exception as exc:
            raise ConnectionError(f"NETCONF connection failed for {host}:{port}: {exc}") from exc

    def close(self) -> None:
        """Close ncclient session cleanly."""
        if self._manager is not None:
            try:
                self._manager.close_session()
            finally:
                self._manager = None

    def is_connected(self) -> bool:
        """Return True if ncclient manager reports connected."""
        return self._manager is not None and bool(getattr(self._manager, "connected", True))

    def get_config(self, source: str = "running", filter_xml: str | None = None) -> str:
        """Run NETCONF <get-config>."""
        if not self.is_connected():
            raise ConnectionError("NETCONF backend is not connected")
        reply = (
            self._manager.get_config(source=source, filter=("subtree", filter_xml))
            if filter_xml
            else self._manager.get_config(source=source)
        )
        return str(reply.xml)

    def edit_config(self, target: str, config_xml: str) -> str:
        """Run NETCONF <edit-config>."""
        if not self.is_connected():
            raise ConnectionError("NETCONF backend is not connected")
        reply = self._manager.edit_config(target=target, config=config_xml)
        return str(reply.xml)


class NetconfTransport:
    """NETCONF transport implementing NEA DeviceTransport contract."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        backend: NetconfBackend | None = None,
    ) -> None:
        if config.transport_type != TransportType.NETCONF or not config.host:
            raise ValidationError("NetconfTransport requires TransportType.NETCONF and host")
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._backend: NetconfBackend = backend or NcclientBackend()

    @property
    def transport_type(self) -> TransportType:
        """Return TransportType.NETCONF."""
        return TransportType.NETCONF

    @property
    def target_key(self) -> str:
        """Return canonical NETCONF target endpoint key."""
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Connect to NETCONF endpoint."""
        del enable_secret
        self.state = ConnectionState.CONNECTING
        host = self.config.host or ""
        port = self.config.port or 830
        username = self.config.username or ""

        def _open() -> None:
            self._backend.connect(
                host=host,
                port=port,
                username=username,
                secret=secret,
                timeout_seconds=self.config.timeout_seconds,
                hostkey_verify=self.config.verify_tls,
            )

        try:
            run_with_retry(_open, self.config.retry_policy)
            self.state = ConnectionState.CONNECTED
        except Exception:
            self.state = ConnectionState.ERROR
            raise

    def disconnect(self) -> None:
        """Close NETCONF session."""
        try:
            self._backend.close()
        finally:
            self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        """Return True if NETCONF backend is open."""
        return self.state == ConnectionState.CONNECTED and self._backend.is_connected()

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Execute a read-only NETCONF <get-config> request.

        Accepts 'running', 'candidate', or XML subtree filter strings.
        """
        del timeout_seconds
        if not self.is_connected():
            raise ConnectionError(f"NETCONF transport {self.target_key} is not connected")
        if not command.strip():
            raise ValidationError("NETCONF read selector must not be empty")
        started = time.perf_counter()
        stripped = command.strip()
        if stripped in {"running", "candidate", "startup"}:
            xml_output = self._backend.get_config(source=stripped)
        elif stripped.startswith("<"):
            xml_output = self._backend.get_config(source="running", filter_xml=stripped)
        else:
            xml_output = self._backend.get_config(source="running")
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return CommandResult(
            command=command,
            output=xml_output,
            success=True,
            exit_code=0,
            duration_ms=round(elapsed_ms, 2),
            transport_type=TransportType.NETCONF,
        )

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Apply approved XML config payloads via NETCONF <edit-config>."""
        del timeout_seconds
        if not self.is_connected():
            raise ConnectionError(f"NETCONF transport {self.target_key} is not connected")
        if not commands:
            raise ValidationError("commands must not be empty")
        results: list[CommandResult] = []
        for payload in commands:
            started = time.perf_counter()
            reply = self._backend.edit_config("running", payload)
            elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
            results.append(
                CommandResult(
                    command=payload,
                    output=reply,
                    success=True,
                    exit_code=0,
                    duration_ms=round(elapsed_ms, 2),
                    transport_type=TransportType.NETCONF,
                )
            )
        return results

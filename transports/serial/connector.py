"""Windows COM/Serial console discovery and device transport."""

from __future__ import annotations

import csv
import io
import logging
import shutil
import subprocess
import time
from collections.abc import Callable
from typing import Protocol

import serial
from pydantic import BaseModel
from serial.tools import list_ports

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError, ValidationError
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    RetryPolicy,
    TransportType,
    run_with_retry,
)

logger = logging.getLogger(__name__)

_KNOWN_TERMINAL_PROCESSES: dict[str, str] = {
    "putty.exe": "PuTTY",
    "ttermpro.exe": "Tera Term",
    "securecrt.exe": "SecureCRT",
    "mobaxterm.exe": "MobaXterm",
    "kitty.exe": "KiTTY",
    "xshell.exe": "Xshell",
}


class SerialPortInfo(BaseModel):
    """Metadata and availability state for a host COM serial port."""

    device: str
    description: str = ""
    hwid: str = ""
    manufacturer: str | None = None
    is_busy: bool = False
    busy_reason: str | None = None
    blocking_process: str | None = None


def _default_process_lister() -> list[str]:
    """List running Windows image names using tasklist."""
    tasklist_exe = shutil.which("tasklist")
    if not tasklist_exe:
        return []
    try:
        completed = subprocess.run(  # noqa: S603
            [tasklist_exe, "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Could not query tasklist for terminal processes: %s", exc)
        return []
    processes: list[str] = []
    reader = csv.reader(io.StringIO(completed.stdout))
    for row in reader:
        if row and row[0].strip():
            processes.append(row[0].strip().lower())
    return processes


def detect_running_terminal_processes(
    process_lister: Callable[[], list[str]] | None = None,
) -> list[str]:
    """Return friendly names of running terminal emulators that often lock COM ports."""
    lister = process_lister or _default_process_lister
    names = {item.lower() for item in lister()}
    detected = [
        friendly
        for exe, friendly in _KNOWN_TERMINAL_PROCESSES.items()
        if exe in names
    ]
    return sorted(set(detected))


def _default_port_lister() -> list[tuple[str, str, str, str | None]]:
    """Enumerate system COM ports via pyserial."""
    items: list[tuple[str, str, str, str | None]] = []
    for port in list_ports.comports():
        items.append(
            (
                str(port.device),
                str(port.description or ""),
                str(port.hwid or ""),
                str(port.manufacturer) if getattr(port, "manufacturer", None) else None,
            )
        )
    return items


def _default_port_probe(port_name: str, baud_rate: int = 9600) -> tuple[bool, str | None]:
    """Attempt quick non-destructive open/close on COM port to detect OS lock."""
    try:
        with serial.Serial(port=port_name, baudrate=baud_rate, timeout=0.2):
            return False, None
    except (serial.SerialException, PermissionError, OSError) as exc:
        return True, str(exc)


def detect_windows_com_ports(
    *,
    port_lister: Callable[[], list[tuple[str, str, str, str | None]]] | None = None,
    port_probe: Callable[[str], tuple[bool, str | None]] | None = None,
    process_lister: Callable[[], list[str]] | None = None,
) -> list[SerialPortInfo]:
    """Discover COM ports on Windows and identify busy ports or terminal conflicts."""
    lister = port_lister or _default_port_lister
    probe = port_probe or (lambda port: _default_port_probe(port))
    running_terminals = detect_running_terminal_processes(process_lister=process_lister)
    ports: list[SerialPortInfo] = []
    for device, description, hwid, manufacturer in lister():
        is_busy, probe_error = probe(device)
        blocking_process: str | None = None
        busy_reason: str | None = None
        if is_busy:
            if running_terminals:
                blocking_process = ", ".join(running_terminals)
                busy_reason = (
                    f"COM port {device} appears busy ({probe_error or 'access denied'}). "
                    f"Active terminal app detected: {blocking_process}."
                )
            else:
                busy_reason = (
                    f"COM port {device} is busy or unavailable: "
                    f"{probe_error or 'access denied'}."
                )
        ports.append(
            SerialPortInfo(
                device=device.upper(),
                description=description,
                hwid=hwid,
                manufacturer=manufacturer,
                is_busy=is_busy,
                busy_reason=busy_reason,
                blocking_process=blocking_process,
            )
        )
    return sorted(ports, key=lambda item: item.device)


class SerialConnectionBackend(Protocol):
    """Low-level byte-stream backend contract for serial console transport."""

    def open(self, port: str, baud_rate: int, timeout_seconds: float) -> None:
        """Open the serial port."""

    def close(self) -> None:
        """Close the serial port."""

    def is_open(self) -> bool:
        """Return True when the underlying port handle is open."""

    def write(self, data: bytes) -> None:
        """Write raw bytes to the serial port."""

    def read_available(self) -> bytes:
        """Read currently buffered bytes from the serial port."""


class PySerialBackend:
    """Production pyserial backend wrapping serial.Serial."""

    def __init__(self) -> None:
        self._handle: serial.Serial | None = None

    def open(self, port: str, baud_rate: int, timeout_seconds: float) -> None:
        """Open a Windows/POSIX serial console handle."""
        try:
            self._handle = serial.Serial(
                port=port,
                baudrate=baud_rate,
                timeout=min(timeout_seconds, 0.5),
                write_timeout=timeout_seconds,
            )
        except (serial.SerialException, PermissionError, OSError) as exc:
            raise ConnectionError(f"Failed to open serial port {port}: {exc}") from exc

    def close(self) -> None:
        """Close the serial handle cleanly if open."""
        if self._handle is not None:
            try:
                if self._handle.is_open:
                    self._handle.close()
            finally:
                self._handle = None

    def is_open(self) -> bool:
        """Return whether the pyserial handle is open."""
        return self._handle is not None and bool(self._handle.is_open)

    def write(self, data: bytes) -> None:
        """Write bytes and flush transmit buffer."""
        if not self.is_open() or self._handle is None:
            raise ConnectionError("Serial port is not open")
        try:
            self._handle.write(data)
            self._handle.flush()
        except (serial.SerialException, OSError) as exc:
            raise ConnectionError(f"Serial write failed: {exc}") from exc

    def read_available(self) -> bytes:
        """Read buffered bytes or a short blocking chunk."""
        if not self.is_open() or self._handle is None:
            raise ConnectionError("Serial port is not open")
        try:
            waiting = int(getattr(self._handle, "in_waiting", 0))
            chunk_size = max(waiting, 1)
            return bytes(self._handle.read(chunk_size))
        except (serial.SerialException, OSError) as exc:
            raise ConnectionError(f"Serial read failed: {exc}") from exc


class SerialTransport:
    """Serial console transport with prompt handling, baud switch, and retries."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        backend: SerialConnectionBackend | None = None,
        prompt_suffixes: tuple[str, ...] = (">", "#", "$", "]$"),
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if config.transport_type != TransportType.SERIAL or not config.serial_port:
            raise ValidationError("SerialTransport requires TransportType.SERIAL and serial_port")
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._backend: SerialConnectionBackend = backend or PySerialBackend()
        self._prompt_suffixes = prompt_suffixes
        self._sleep = sleep_fn

    @property
    def transport_type(self) -> TransportType:
        """Return TransportType.SERIAL."""
        return TransportType.SERIAL

    @property
    def target_key(self) -> str:
        """Return canonical serial target key."""
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Open serial port and optionally complete console login / enable escalation."""
        self.state = ConnectionState.CONNECTING
        assert self.config.serial_port is not None

        def _open_port() -> None:
            self._backend.open(
                self.config.serial_port or "",
                self.config.baud_rate,
                self.config.timeout_seconds,
            )

        try:
            run_with_retry(_open_port, self.config.retry_policy, sleep_fn=self._sleep)
            if self.config.username or secret:
                self._backend.write(b"\r\n")
                banner = self._read_until_prompt_or_auth(self.config.timeout_seconds)
                lower_banner = banner.lower()
                if "username:" in lower_banner or "login:" in lower_banner:
                    if not self.config.username:
                        raise AuthenticationError("Console prompted for username but none provided")
                    self._backend.write(f"{self.config.username}\r\n".encode())
                    banner = self._read_until_prompt_or_auth(self.config.timeout_seconds)
                    lower_banner = banner.lower()
                if "password:" in lower_banner:
                    if not secret:
                        raise AuthenticationError("Console prompted for password but none provided")
                    self._backend.write(f"{secret}\r\n".encode())
                    after_auth = self._read_until_prompt_or_auth(self.config.timeout_seconds)
                    if self._looks_like_auth_failure(after_auth):
                        raise AuthenticationError(
                            f"Serial authentication rejected on {self.config.serial_port}"
                        )
            if enable_secret:
                self._backend.write(b"enable\r\n")
                prompt_text = self._read_until_prompt_or_auth(self.config.timeout_seconds)
                if "password:" in prompt_text.lower():
                    self._backend.write(f"{enable_secret}\r\n".encode())
                    after_enable = self._read_until_prompt_or_auth(self.config.timeout_seconds)
                    if self._looks_like_auth_failure(after_enable):
                        raise AuthenticationError(
                            f"Enable password rejected on {self.config.serial_port}"
                        )
            self.state = ConnectionState.CONNECTED
        except Exception:
            self.state = ConnectionState.ERROR
            self._backend.close()
            raise

    def disconnect(self) -> None:
        """Close the serial console session."""
        try:
            self._backend.close()
        finally:
            self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        """Return True if port handle is open and transport is CONNECTED."""
        return self.state == ConnectionState.CONNECTED and self._backend.is_open()

    def reconfigure_baud_rate(self, new_baud_rate: int) -> None:
        """Reconnect the serial session at a different baud rate."""
        was_connected = self.is_connected()
        self.config.baud_rate = new_baud_rate
        if was_connected:
            self.disconnect()
            self.connect()

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Send a single CLI command over serial and read response until prompt."""
        if not self.is_connected():
            raise ConnectionError(f"Serial transport {self.target_key} is not connected")
        if not command.strip():
            raise ValidationError("Command must not be empty")
        timeout = timeout_seconds or self.config.timeout_seconds
        started = time.perf_counter()
        self._backend.write(f"{command.rstrip()}\r\n".encode())
        raw_output = self._read_until_prompt_or_auth(timeout)
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return CommandResult(
            command=command,
            output=raw_output,
            success=True,
            exit_code=0,
            duration_ms=round(elapsed_ms, 2),
            transport_type=TransportType.SERIAL,
            metadata={"serial_port": self.config.serial_port, "baud_rate": self.config.baud_rate},
        )

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Send an ordered sequence of approved configuration lines over serial."""
        if not commands:
            raise ValidationError("commands must not be empty")
        return [self.send_command(cmd, timeout_seconds=timeout_seconds) for cmd in commands]

    def _read_until_prompt_or_auth(self, timeout_seconds: float) -> str:
        """Accumulate decoded serial bytes until a CLI/auth prompt or timeout."""
        deadline = time.monotonic() + timeout_seconds
        chunks: list[str] = []
        while True:
            raw = self._backend.read_available()
            if raw:
                chunks.append(raw.decode("utf-8", errors="replace"))
                combined = "".join(chunks)
                trimmed = combined.rstrip()
                lower_trimmed = trimmed.lower()
                if (
                    trimmed.endswith(self._prompt_suffixes)
                    or lower_trimmed.endswith("username:")
                    or lower_trimmed.endswith("login:")
                    or lower_trimmed.endswith("password:")
                    or self._looks_like_auth_failure(combined)
                ):
                    return combined
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Serial read timed out after {timeout_seconds}s on {self.config.serial_port}"
                )
            self._sleep(0.01)

    @staticmethod
    def _looks_like_auth_failure(text: str) -> bool:
        lowered = text.lower()
        return any(
            marker in lowered
            for marker in ("authentication failed", "invalid password", "access denied", "% bad")
        )


def make_retry_policy(max_attempts: int = 3) -> RetryPolicy:
    """Create standard serial retry policy."""
    return RetryPolicy(max_attempts=max_attempts)

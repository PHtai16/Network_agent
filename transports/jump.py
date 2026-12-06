"""Interactive SSH jump executor running bounded read-only checks via a parent session."""

from __future__ import annotations

import logging
import time
from typing import Protocol

from pydantic import BaseModel, Field

from core.exceptions import AuthenticationError, TimeoutError
from security.redaction.redactor import SecretRedactor
from transports.base import CommandResult, TransportType
from transports.guards import ReadOnlyCommandGuard
from transports.serial.connector import (
    _PAGER_PROMPT_RE,
    SerialTransport,
    strip_ansi_sequences,
)
from transports.ssh.connector import NetmikoSshBackend

logger = logging.getLogger(__name__)


class InteractiveJumpChannel(Protocol):
    """Low-level interactive terminal channel used for nested CLI SSH jumps."""

    def write_line(self, line: str) -> None:
        """Send a newline-terminated CLI line."""

    def write_raw(self, data: str) -> None:
        """Send raw control bytes/characters without appending newline."""

    def read_until(self, timeout_seconds: float) -> str:
        """Read channel output until prompt, auth challenge, or timeout."""


class SerialJumpChannel:
    """InteractiveJumpChannel adapter backed by an open SerialTransport."""

    def __init__(self, transport: SerialTransport) -> None:
        self._transport = transport

    def write_line(self, line: str) -> None:
        self._transport._backend.write(f"{line.rstrip()}\r\n".encode())

    def write_raw(self, data: str) -> None:
        self._transport._backend.write(data.encode("utf-8"))

    def read_until(self, timeout_seconds: float) -> str:
        return self._transport._read_until_prompt_or_auth(timeout_seconds)


class NetmikoJumpChannel:
    """InteractiveJumpChannel adapter backed by a live NetmikoSshBackend."""

    def __init__(self, backend: NetmikoSshBackend) -> None:
        self._backend = backend

    def write_line(self, line: str) -> None:
        self._backend.write_raw(f"{line.rstrip()}\n")

    def write_raw(self, data: str) -> None:
        self._backend.write_raw(data)

    def read_until(self, timeout_seconds: float) -> str:
        deadline = time.monotonic() + timeout_seconds
        chunks: list[str] = []
        pages_advanced = 0
        while time.monotonic() < deadline:
            text = self._backend.read_channel_nonblocking()
            if text:
                chunks.append(text)
                cleaned = strip_ansi_sequences("".join(chunks))
                pager_match = _PAGER_PROMPT_RE.search(cleaned)
                if pager_match and pages_advanced < 40:
                    pages_advanced += 1
                    chunks = [_PAGER_PROMPT_RE.sub("", cleaned)]
                    self._backend.write_raw(" ")
                    deadline = time.monotonic() + timeout_seconds
                    continue
                trimmed = cleaned.rstrip()
                if (
                    trimmed.endswith((">", "#", "$", "]$", "] >"))
                    or trimmed.lower().endswith(("password:", "yes/no)?", "(yes/no):", "login:"))
                ):
                    return "".join(chunks)
            time.sleep(0.05)
        raise TimeoutError(f"SSH jump channel timed out after {timeout_seconds}s")


class SshJumpRequest(BaseModel):
    """Validated parameters for executing read-only commands via parent SSH jump."""

    target_host: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    parent_vendor: str = "cisco"
    target_vendor: str = "auto"
    port: int = Field(default=22, ge=1, le=65535)
    commands: list[str] = Field(min_length=1)
    timeout_seconds: float = Field(default=10.0, gt=0.5, le=120.0)


class SshJumpResult(BaseModel):
    """Sanitized outcome of an SSH jump inspection from Core/Distribution to target."""

    target_host: str
    target_vendor: str
    connected: bool
    returned_to_parent_prompt: bool
    command_results: list[CommandResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None


def build_vendor_jump_command(request: SshJumpRequest) -> str:
    """Return idiomatic CLI SSH invocation command for the parent network OS."""
    parent = request.parent_vendor.strip().lower()
    if parent == "mikrotik":
        return (
            f"/system/ssh address={request.target_host} "
            f"user={request.username} port={request.port}"
        )
    if parent == "fortinet":
        return f"execute ssh {request.username}@{request.target_host} {request.port}"
    if parent == "juniper":
        return f"ssh {request.username}@{request.target_host}"
    if parent == "huawei":
        return f"stelnet {request.target_host} {request.port}"
    return f"ssh -l {request.username} {request.target_host}"


class SshJumpExecutor:
    """Executes read-only commands on a downstream host jumped from an active CLI session."""

    def __init__(
        self,
        *,
        redactor: SecretRedactor,
        guard: ReadOnlyCommandGuard | None = None,
    ) -> None:
        self._redactor = redactor
        self._guard = guard or ReadOnlyCommandGuard()

    def execute_jump(
        self,
        channel: InteractiveJumpChannel,
        request: SshJumpRequest,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> SshJumpResult:
        """Jump from an active parent session to ``target_host``, run show cmds, and exit."""
        for cmd in request.commands:
            self._guard.assert_read_only(cmd, vendor=request.target_vendor)

        self._redactor.register_secret(secret)
        self._redactor.register_secret(enable_secret)

        results: list[CommandResult] = []
        warnings: list[str] = []
        connected = False
        returned = False
        jump_cmd = build_vendor_jump_command(request)

        try:
            channel.write_line(jump_cmd)
            screen = channel.read_until(request.timeout_seconds)
            lower = strip_ansi_sequences(screen).lower()

            if "(yes/no" in lower or "continue connecting" in lower:
                channel.write_line("yes")
                screen = channel.read_until(request.timeout_seconds)
                lower = strip_ansi_sequences(screen).lower()

            if "username:" in lower or "login:" in lower:
                channel.write_line(request.username)
                screen = channel.read_until(request.timeout_seconds)
                lower = strip_ansi_sequences(screen).lower()

            if "password:" in lower:
                if not secret:
                    raise AuthenticationError(
                        f"SSH jump to {request.target_host} requested password but none provided"
                    )
                channel.write_line(secret)
                screen = channel.read_until(request.timeout_seconds)
                lower = strip_ansi_sequences(screen).lower()

            if self._looks_failed(lower):
                raise AuthenticationError(
                    self._redactor.redact_text(
                        f"SSH jump to {request.target_host} failed: {screen.strip()}"
                    )
                )

            if enable_secret and lower.rstrip().endswith(">"):
                channel.write_line("enable")
                en_screen = channel.read_until(request.timeout_seconds)
                if "password:" in en_screen.lower():
                    channel.write_line(enable_secret)
                    _ = channel.read_until(request.timeout_seconds)

            connected = True
            for cmd in request.commands:
                started = time.perf_counter()
                stripped_cmd = cmd.rstrip()
                is_help_probe = stripped_cmd.endswith("?")
                if is_help_probe:
                    channel.write_raw(stripped_cmd)
                    raw_out = channel.read_until(request.timeout_seconds)
                    channel.write_raw("\x15")
                    try:
                        _ = channel.read_until(0.2)
                    except TimeoutError:
                        pass
                else:
                    channel.write_line(cmd)
                    raw_out = channel.read_until(request.timeout_seconds)
                cleaned_out = self._redactor.redact_text(strip_ansi_sequences(raw_out))
                meta: dict[str, object] = {"jump_target": request.target_host}
                if is_help_probe:
                    meta["help_probe"] = True
                    meta["buffer_cleared"] = True
                results.append(
                    CommandResult(
                        command=cmd,
                        output=cleaned_out,
                        success=True,
                        exit_code=0,
                        duration_ms=round(max((time.perf_counter() - started) * 1000.0, 0.0), 2),
                        transport_type=TransportType.SSH,
                        metadata=meta,
                    )
                )
        except Exception as exc:
            safe_err = self._redactor.redact_text(str(exc))
            logger.warning("SSH jump to %s aborted: %s", request.target_host, safe_err)
            return SshJumpResult(
                target_host=request.target_host,
                target_vendor=request.target_vendor,
                connected=connected,
                returned_to_parent_prompt=self._ensure_exit(
                    channel,
                    request.timeout_seconds,
                    was_connected=connected,
                ),
                command_results=results,
                warnings=warnings,
                error=safe_err,
            )
        finally:
            if connected:
                returned = self._ensure_exit(
                    channel,
                    request.timeout_seconds,
                    was_connected=True,
                )
                if not returned:
                    warnings.append("Parent prompt confirmation timed out after jump exit")

        return SshJumpResult(
            target_host=request.target_host,
            target_vendor=request.target_vendor,
            connected=connected,
            returned_to_parent_prompt=returned,
            command_results=results,
            warnings=warnings,
        )

    @staticmethod
    def _ensure_exit(
        channel: InteractiveJumpChannel,
        timeout_seconds: float,
        *,
        was_connected: bool = True,
    ) -> bool:
        try:
            if was_connected:
                channel.write_line("exit")
            else:
                channel.write_raw("\x03")
            tail = strip_ansi_sequences(channel.read_until(min(timeout_seconds, 3.0))).rstrip()
            if tail.endswith((">", "#", "$", "]$", "] >")):
                return True
        except Exception:  # noqa: BLE001
            try:
                channel.write_raw("\x03")
                if was_connected:
                    channel.write_line("exit")
                return True
            except Exception:  # noqa: BLE001
                return False
        return False

    @staticmethod
    def _looks_failed(lower: str) -> bool:
        return any(
            marker in lower
            for marker in (
                "authentication failed",
                "permission denied",
                "connection refused",
                "connection timed out",
                "unreachable",
                "% bad",
            )
        )

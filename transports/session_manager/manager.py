"""Device connection lifecycle, locking, transcript scrubbing, and approval gate."""

from __future__ import annotations

import logging
import re
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    ConflictError,
    ConnectionError,
    NotFoundError,
    ValidationError,
)
from database.models.entities import ApprovalModel, DeviceModel, DeviceSessionModel
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.credentials.vault import CredentialVaultService
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    DeviceTransport,
    TransportType,
)
from transports.guards import ReadOnlyCommandGuard
from transports.netconf.connector import NetconfTransport
from transports.restconf.connector import RestconfTransport
from transports.serial.connector import SerialTransport
from transports.ssh.connector import SshTransport
from transports.vendor_api.connector import VendorApiTransport

logger = logging.getLogger(__name__)

_EXTRA_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(Authorization:\s*(?:Bearer|Basic)\s+)[^\s\r\n]+", re.IGNORECASE),
    re.compile(r"(password\s+)[0-9a-zA-Z!@#$%^&*()_+\-=\[\]{};:'\",.<>/?\\|`~]+", re.IGNORECASE),
    re.compile(r"(secret\s+)[0-9a-zA-Z!@#$%^&*()_+\-=\[\]{};:'\",.<>/?\\|`~]+", re.IGNORECASE),
)


class ManagedSessionInfo(BaseModel):
    """Metadata describing an active or closed device connection session."""

    session_id: str
    project_id: str | None = None
    device_id: str
    transport_type: TransportType
    target_key: str
    state: ConnectionState
    transcript_path: str
    opened_at: datetime
    last_activity_at: datetime


class SecureTranscriptWriter:
    """Append-only session transcript writer enforcing mandatory secret redaction."""

    def __init__(
        self,
        transcripts_dir: Path,
        session_id: str,
        redactor: SecretRedactor,
    ) -> None:
        self._dir = transcripts_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self.path = self._dir / f"{session_id}.log"
        self._redactor = redactor
        self._ephemeral_secrets: set[str] = set()

    def register_ephemeral_secret(self, secret: str | None) -> None:
        """Register session secret only for scrubbing transcripts without mutating global state."""
        if secret and len(secret) >= 2:
            self._ephemeral_secrets.add(secret)
            self._redactor.register_secret(secret)

    def sanitize(self, text: str) -> str:
        """Strip all known secrets and credential headers from transcript content."""
        cleaned = self._redactor.redact_text(text)
        for secret in sorted(self._ephemeral_secrets, key=len, reverse=True):
            cleaned = cleaned.replace(secret, REDACTED_TOKEN)
        for pattern in _EXTRA_SECRET_PATTERNS:
            cleaned = pattern.sub(rf"\1{REDACTED_TOKEN}", cleaned)
        return cleaned

    def append(self, direction: str, payload: str) -> None:
        """Append a single redacted transcript event line cleanly."""
        timestamp = datetime.now(UTC).isoformat()
        sanitized = self.sanitize(payload)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp}] [{direction}] {sanitized}\n")


def _default_transport_factory(config: ConnectionConfig) -> DeviceTransport:
    """Instantiate concrete transport matching ConnectionConfig.transport_type."""
    match config.transport_type:
        case TransportType.SERIAL:
            return SerialTransport(config)
        case TransportType.SSH:
            return SshTransport(config)
        case TransportType.NETCONF:
            return NetconfTransport(config)
        case TransportType.RESTCONF:
            return RestconfTransport(config)
        case TransportType.VENDOR_API:
            return VendorApiTransport(config)


class _SessionRecord:
    """Internal mutable holder for a live session and its lock key."""

    def __init__(
        self,
        *,
        info: ManagedSessionInfo,
        transport: DeviceTransport,
        writer: SecureTranscriptWriter,
        config: ConnectionConfig,
        exclusive: bool,
        persisted_in_db: bool,
    ) -> None:
        self.info = info
        self.transport = transport
        self.writer = writer
        self.config = config
        self.exclusive = exclusive
        self.persisted_in_db = persisted_in_db


class ConnectionSessionManager:
    """Coordinates exclusive target locks, vault secret injection, transcripts, and lifecycle."""

    def __init__(
        self,
        *,
        transcripts_dir: Path,
        redactor: SecretRedactor,
        vault_service: CredentialVaultService | None = None,
        session_factory: sessionmaker[Session] | None = None,
        audit_service: AuditLogService | None = None,
        transport_factory: Callable[[ConnectionConfig], DeviceTransport] | None = None,
    ) -> None:
        self._transcripts_dir = transcripts_dir
        self._redactor = redactor
        self._vault_service = vault_service
        self._session_factory = session_factory
        self._audit_service = audit_service
        self._transport_factory = transport_factory or _default_transport_factory
        self._guard = ReadOnlyCommandGuard()
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionRecord] = {}
        self._target_locks: dict[str, str] = {}

    def open_session(
        self,
        *,
        device_id: str,
        config: ConnectionConfig,
        project_id: str | None = None,
        secret: str | None = None,
        enable_secret: str | None = None,
        exclusive: bool | None = None,
        transport: DeviceTransport | None = None,
    ) -> ManagedSessionInfo:
        """Open a tracked connection session, acquiring exclusive lock when required."""
        is_exclusive = (
            exclusive
            if exclusive is not None
            else config.transport_type == TransportType.SERIAL
        )
        target_key = config.target_key
        with self._lock:
            existing_holder = self._target_locks.get(target_key)
            if is_exclusive and existing_holder is not None:
                raise ConflictError(
                    f"Target {target_key} is already locked by active session {existing_holder}"
                )

            resolved_secret = secret
            if resolved_secret is None and config.credential_id and self._vault_service is not None:
                resolved_secret = self._vault_service.retrieve_secret(config.credential_id)

            session_id = str(uuid.uuid4())
            writer = SecureTranscriptWriter(self._transcripts_dir, session_id, self._redactor)
            writer.register_ephemeral_secret(resolved_secret)
            writer.register_ephemeral_secret(enable_secret)

            active_transport = transport or self._transport_factory(config)
            if is_exclusive:
                self._target_locks[target_key] = session_id

        try:
            active_transport.connect(secret=resolved_secret, enable_secret=enable_secret)
            writer.append(
                "EVENT",
                f"Connected {config.transport_type.value} target={target_key} "
                f"user={config.username or ''}",
            )
        except Exception as exc:
            writer.append("ERROR", f"Connection failed on {target_key}: {exc}")
            with self._lock:
                if self._target_locks.get(target_key) == session_id:
                    self._target_locks.pop(target_key, None)
            self._record_audit(
                action="session.connect_failed",
                device_id=device_id,
                project_id=project_id,
                outcome="failure",
                details={"target_key": target_key, "error": str(exc)},
            )
            raise

        now = datetime.now(UTC)
        info = ManagedSessionInfo(
            session_id=session_id,
            project_id=project_id,
            device_id=device_id,
            transport_type=config.transport_type,
            target_key=target_key,
            state=active_transport.state,
            transcript_path=str(writer.path),
            opened_at=now,
            last_activity_at=now,
        )
        persisted = self._persist_session_open(info)
        with self._lock:
            self._sessions[session_id] = _SessionRecord(
                info=info,
                transport=active_transport,
                writer=writer,
                config=config,
                exclusive=is_exclusive,
                persisted_in_db=persisted,
            )
        self._record_audit(
            action="session.opened",
            device_id=device_id,
            project_id=project_id,
            outcome="success",
            details={"session_id": session_id, "target_key": target_key},
        )
        return info

    def execute(
        self,
        session_id: str,
        command: str,
        *,
        timeout_seconds: float | None = None,
        reconnect_if_dropped: bool = True,
    ) -> CommandResult:
        """Execute a read-only or diagnostic command inside a managed session."""
        record = self._get_record(session_id)
        if not record.transport.is_connected():
            if not reconnect_if_dropped:
                raise ConnectionError(f"Session {session_id} is disconnected")
            self.reconnect(session_id)
            record = self._get_record(session_id)

        record.writer.append("TX", command)
        result = record.transport.send_command(command, timeout_seconds=timeout_seconds)
        record.writer.append("RX", result.output)
        record.info.last_activity_at = datetime.now(UTC)
        record.info.state = record.transport.state
        return result

    def execute_read_only(
        self,
        session_id: str,
        command: str,
        *,
        vendor: str = "auto",
        timeout_seconds: float | None = None,
        reconnect_if_dropped: bool = True,
    ) -> CommandResult:
        """Verify command passes ReadOnlyCommandGuard before executing in a session."""
        self._guard.assert_read_only(command, vendor=vendor)
        return self.execute(
            session_id,
            command,
            timeout_seconds=timeout_seconds,
            reconnect_if_dropped=reconnect_if_dropped,
        )

    def execute_config(
        self,
        session_id: str,
        commands: list[str],
        *,
        approval_token_id: str | None = None,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Execute configuration commands ONLY when a valid approval token is presented."""
        if not approval_token_id or not approval_token_id.strip():
            raise ApprovalRequiredError(
                "Configuration command execution requires a non-empty approval_token_id"
            )
        record = self._get_record(session_id)
        self._verify_approval_token(
            approval_token_id=approval_token_id.strip(),
            device_id=record.info.device_id,
        )
        if not record.transport.is_connected():
            raise ConnectionError(f"Session {session_id} is not connected")

        for cmd in commands:
            record.writer.append("TX_CONFIG", cmd)
        results = record.transport.send_config_commands(commands, timeout_seconds=timeout_seconds)
        for res in results:
            record.writer.append("RX_CONFIG", res.output)
        record.info.last_activity_at = datetime.now(UTC)
        self._record_audit(
            action="session.config_executed",
            device_id=record.info.device_id,
            project_id=record.info.project_id,
            outcome="success",
            details={
                "session_id": session_id,
                "approval_token_id": approval_token_id.strip(),
                "command_count": len(commands),
            },
        )
        return results

    def reconnect(
        self,
        session_id: str,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> ManagedSessionInfo:
        """Reconnect an existing managed session cleanly while preserving its session ID."""
        record = self._get_record(session_id)
        resolved_secret = secret
        if (
            resolved_secret is None
            and record.config.credential_id
            and self._vault_service is not None
        ):
            resolved_secret = self._vault_service.retrieve_secret(record.config.credential_id)
        record.writer.register_ephemeral_secret(resolved_secret)
        record.writer.register_ephemeral_secret(enable_secret)
        record.transport.disconnect()
        record.transport.connect(secret=resolved_secret, enable_secret=enable_secret)
        record.info.state = record.transport.state
        record.info.last_activity_at = datetime.now(UTC)
        record.writer.append("EVENT", f"Reconnected target={record.info.target_key}")
        return record.info

    def close_session(self, session_id: str) -> ManagedSessionInfo:
        """Disconnect transport, release exclusive target locks, and close session."""
        with self._lock:
            record = self._sessions.pop(session_id, None)
            if record is None:
                raise NotFoundError(f"Session not found: {session_id}")
            if self._target_locks.get(record.info.target_key) == session_id:
                self._target_locks.pop(record.info.target_key, None)

        try:
            record.transport.disconnect()
        finally:
            record.info.state = ConnectionState.DISCONNECTED
            record.info.last_activity_at = datetime.now(UTC)
            record.writer.append("EVENT", "Session closed")
            if record.persisted_in_db:
                self._persist_session_closed(record.info)
            self._record_audit(
                action="session.closed",
                device_id=record.info.device_id,
                project_id=record.info.project_id,
                outcome="success",
                details={"session_id": session_id, "target_key": record.info.target_key},
            )
        return record.info

    def close_all(self) -> int:
        """Close every active session during application shutdown."""
        with self._lock:
            session_ids = list(self._sessions.keys())
        closed = 0
        for sid in session_ids:
            try:
                self.close_session(sid)
                closed += 1
            except Exception as exc:
                logger.warning("Failed closing session %s on shutdown: %s", sid, exc)
        return closed

    def list_sessions(self, *, project_id: str | None = None) -> list[ManagedSessionInfo]:
        """Return currently active sessions, optionally filtered by project."""
        with self._lock:
            items = [record.info for record in self._sessions.values()]
        if project_id is not None:
            return [item for item in items if item.project_id == project_id]
        return items

    def get_session(self, session_id: str) -> ManagedSessionInfo:
        """Return metadata for a single active session."""
        return self._get_record(session_id).info

    def _get_record(self, session_id: str) -> _SessionRecord:
        with self._lock:
            record = self._sessions.get(session_id)
        if record is None:
            raise NotFoundError(f"Session not found: {session_id}")
        return record

    def _verify_approval_token(self, *, approval_token_id: str, device_id: str) -> None:
        if self._session_factory is None:
            return
        with session_scope(self._session_factory) as db:
            approval = db.get(ApprovalModel, approval_token_id)
            if approval is None:
                raise ApprovalRequiredError(
                    f"Approval token {approval_token_id} was not found"
                )
            if approval.status == "invalidated":
                raise ApprovalInvalidatedError(
                    f"Approval token {approval_token_id} has been invalidated"
                )
            if approval.status != "approved":
                raise ApprovalRequiredError(
                    f"Approval token {approval_token_id} status is '{approval.status}', "
                    "not approved"
                )
            if approval.device_id and approval.device_id != device_id:
                raise ValidationError(
                    f"Approval token {approval_token_id} is bound to device "
                    f"{approval.device_id}, not {device_id}"
                )

    def _persist_session_open(self, info: ManagedSessionInfo) -> bool:
        if self._session_factory is None:
            return False
        with session_scope(self._session_factory) as db:
            if db.get(DeviceModel, info.device_id) is None:
                return False
            db.add(
                DeviceSessionModel(
                    id=info.session_id,
                    device_id=info.device_id,
                    transport_type=info.transport_type.value,
                    status=info.state.value,
                    transcript_path=info.transcript_path,
                    started_at=info.opened_at,
                )
            )
            return True

    def _persist_session_closed(self, info: ManagedSessionInfo) -> None:
        if self._session_factory is None:
            return
        with session_scope(self._session_factory) as db:
            row = db.get(DeviceSessionModel, info.session_id)
            if row is not None:
                row.status = info.state.value
                row.ended_at = info.last_activity_at

    def _record_audit(
        self,
        *,
        action: str,
        device_id: str,
        project_id: str | None,
        outcome: str,
        details: dict[str, str | int],
    ) -> None:
        if self._audit_service is None:
            return
        try:
            self._audit_service.record(
                actor="session_manager",
                action=action,
                resource_type="device_session",
                resource_id=device_id,
                outcome=outcome,
                project_id=project_id,
                details=details,
            )
        except Exception as exc:
            logger.debug("Skipping audit log for %s: %s", action, exc)

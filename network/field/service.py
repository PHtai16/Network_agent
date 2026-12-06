"""Orchestrates V2 personal field operations over Serial Console, SSH, and SSH Jump."""

from __future__ import annotations

import difflib
import getpass
import hashlib
import hmac
import json
import logging
import re
import secrets
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, SecretStr

from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    NotFoundError,
    ValidationError,
)
from core.workflow.dependency_graph import DependencyGraph, DependencyTaskNode
from drivers.base.models import VerificationStatus
from drivers.base.registry import CapabilityRegistry, DriverRegistry
from network.configuration.anti_lockout import AntiLockoutAnalyzer, AntiLockoutReport
from network.inventory.field_inventory import FieldDeviceInventory, FieldDeviceRecord
from security.audit.audit_logger import AuditLogService
from security.credentials.vault import CredentialStoreRequest, CredentialVaultService
from security.redaction.redactor import SecretRedactor
from transports.base import (
    CommandResult,
    ConnectionConfig,
    DeviceTransport,
    TransportType,
    default_baud_rate_for_vendor,
)
from transports.guards import ReadOnlyCommandGuard
from transports.jump import (
    InteractiveJumpChannel,
    NetmikoJumpChannel,
    SerialJumpChannel,
    SshJumpExecutor,
    SshJumpRequest,
    SshJumpResult,
)
from transports.serial.connector import (
    SerialPortInfo,
    SerialTransport,
    detect_vendor_from_text,
    detect_windows_com_ports,
)
from transports.session_manager.manager import ConnectionSessionManager
from transports.ssh.connector import NetmikoSshBackend, SshTransport

logger = logging.getLogger("nea.network.field")

_TRIAGE_BUNDLES: dict[str, list[str]] = {
    "cisco": [
        "show version",
        "show ip interface brief",
        "show interfaces status",
        "show interfaces status err-disabled",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show spanning-tree",
        "show ip route",
        "show arp",
        "show power inline",
        "show logging",
    ],
    "mikrotik": [
        "/system/resource/print",
        "/interface/print",
        "/interface/ethernet/print",
        "/interface/bridge/vlan/print",
        "/ip/address/print",
        "/ip/arp/print",
        "/routing/route/print",
        "/log/print",
    ],
    "fortinet": [
        "get system status",
        "get system performance status",
        "get system interface physical",
        "get router info routing-table all",
        "diagnose sys session stat",
        "diagnose netlink interface list",
    ],
    "juniper": [
        "show version",
        "show interfaces terse",
        "show lldp neighbors",
        "show route",
        "show arp",
    ],
    "huawei": [
        "display version",
        "display interface brief",
        "display lldp neighbor brief",
        "display ip routing-table",
        "display logbuffer",
    ],
    "aruba": [
        "show version",
        "show interface brief",
        "show lldp neighbor-info",
        "show vlan",
        "show ip route",
    ],
    "ruijie": [
        "show version",
        "show interfaces status",
        "show vlan",
        "show aggregateport summary",
        "show poe powersupply",
        "show poe interfaces status",
        "show ip route",
        "show logging",
    ],
    "tp-link": [
        "show system-info",
        "show interface status",
        "show vlan brief",
        "show etherchannel summary",
        "show ip route",
    ],
}

_RUNNING_CONFIG_CMD: dict[str, str] = {
    "cisco": "show running-config",
    "nxos": "show running-config",
    "aruba": "show running-config",
    "ruijie": "show running-config",
    "tp-link": "show running-config",
    "huawei": "display current-configuration",
    "juniper": "show configuration",
    "fortinet": "show",
    "mikrotik": "/export compact",
}

_SAVE_CONFIG_CMD: dict[str, str] = {
    "cisco": "write memory",
    "nxos": "copy running-config startup-config",
    "aruba": "write memory",
    "ruijie": "write",
    "tp-link": "copy running-config startup-config",
    "huawei": "save",
    "fortinet": "execute cfg save",
}

_SAFETY_TIMER_CMD: dict[str, list[str]] = {
    "cisco": ["reload in {minutes}"],
    "juniper": ["commit confirmed {minutes}"],
    "huawei": ["commit trial {seconds}"],
    "aruba": ["checkpoint auto {minutes}"],
}


class TriageFinding(BaseModel):
    """Structured anomaly detected deterministically from show outputs."""

    severity: Literal["INFO", "WARNING", "CRITICAL"]
    category: str
    summary: str
    evidence_excerpt: str


class TriageReport(BaseModel):
    """Sanitized L1-L4 field triage bundle result with anomaly findings and next steps."""

    target: str
    detected_vendor: str
    commands_run: list[str]
    findings: list[TriageFinding] = Field(default_factory=list)
    neighbor_ips: list[str] = Field(default_factory=list)
    next_hop_guidance: str
    command_outputs: list[CommandResult] = Field(default_factory=list)
    report_path: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FieldBackupDTO(BaseModel):
    """Metadata of one redacted running-config backup file saved under runtime dir."""

    device_name: str
    vendor: str
    kind: str
    file_path: str
    sha256: str
    size_bytes: int
    created_at: datetime


class StagedChangeRecord(BaseModel):
    """Pending dynamic CLI config staged for 1-step human confirmation."""

    change_id: str
    device_name: str
    vendor: str
    driver_status: str
    description: str = ""
    commands: list[str]
    diff_text: str
    diff_hash: str
    syntax_valid: bool
    syntax_errors: list[str] = Field(default_factory=list)
    anti_lockout: AntiLockoutReport
    verify_commands: list[str] = Field(default_factory=list)
    status: Literal["staged", "applied", "failed"] = "staged"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApplyStagedResult(BaseModel):
    """Execution result of applying a single staged configuration with backup & verify."""

    change_id: str
    device_name: str
    vendor: str
    diff_hash: str
    backup_path: str | None = None
    backup_sha256: str | None = None
    applied_command_count: int = 0
    saved: bool = False
    verify_results: list[CommandResult] = Field(default_factory=list)
    status: Literal["applied", "failed"]
    error: str | None = None


class BatchDeviceStepSpec(BaseModel):
    """Single device entry inside a multi-floor YAML deployment manifest."""

    step_id: str = Field(min_length=1, max_length=64)
    device_name: str = Field(min_length=1, max_length=64)
    config_file: str | None = None
    commands: list[str] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)
    verify_commands: list[str] = Field(default_factory=list)
    enable_safety_timer: bool = False


class BatchDeployManifest(BaseModel):
    """Multi-floor deployment manifest describing per-device CLI files and DAG ordering."""

    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    environment: Literal["lab", "production"] = "lab"
    steps: list[BatchDeviceStepSpec] = Field(min_length=1)


class BatchStagedPlan(BaseModel):
    """Staged multi-device plan locked to one aggregate SHA-256 ``plan_hash``."""

    plan_id: str
    name: str
    manifest_path: str
    execution_order: list[str]
    staged_changes: list[StagedChangeRecord]
    plan_hash: str
    highest_risk: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class BatchDeviceStepResult(BaseModel):
    """Outcome of one device inside a batch deployment run."""

    step_id: str
    device_name: str
    status: Literal["PASS", "FAIL", "BLOCKED", "DRY_RUN"]
    change_id: str
    diff_hash: str
    backup_path: str | None = None
    verify_count: int = 0
    detail: str = ""


class BatchExecutionReport(BaseModel):
    """Summary of an offline or MCP batch multi-floor deployment."""

    plan_id: str
    name: str
    plan_hash: str
    dry_run: bool
    results: list[BatchDeviceStepResult]
    report_path: str | None = None
    passed_count: int
    failed_count: int
    blocked_count: int
    dry_run_count: int = 0


class RollbackGuideResult(BaseModel):
    """Verified backup reference plus vendor rollback commands and manual recovery steps."""

    device_name: str
    vendor: str
    latest_backup_path: str | None
    latest_backup_sha256: str | None
    has_oob: bool
    safety_mechanism: str
    rollback_commands: list[str]
    manual_recovery_steps: list[str]


_AUTOMATED_APPROVERS: frozenset[str] = frozenset(
    {
        "",
        "ai",
        "ai_agent",
        "agent",
        "llm",
        "auto",
        "automated",
        "system",
        "bot",
        "mcp_client",
        "external_mcp_client",
        "native_ai_chat",
        "training_loop",
        "simulator",
        "unknown",
        "anonymous",
        "none",
        "null",
    }
)


_OPERATOR_PIN_VAULT_KEY = "nea-operator-approval-pin"
_PIN_PBKDF2_ITERATIONS = 200_000


def hash_operator_pin(pin: str) -> str:
    """Hash a human operator approval PIN with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    cleaned = pin.strip()
    if len(cleaned) < 6:
        raise ValidationError("Operator approval PIN must be at least 6 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), salt, _PIN_PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${salt.hex()}${digest.hex()}"


def verify_operator_pin(pin: str, encoded: str) -> bool:
    """Verify an operator approval PIN against a stored PBKDF2-HMAC-SHA256 hash."""
    cleaned = pin.strip()
    if not cleaned:
        return False
    parts = encoded.strip().split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), salt, _PIN_PBKDF2_ITERATIONS)
    return hmac.compare_digest(actual, expected)


def format_approval_challenge_phrase(content_hash: str, challenge_code: str) -> str:
    """Build exact one-time interactive confirmation phrase bound to target content hash."""
    return f"APPROVE {content_hash.strip()[:12]} {challenge_code.strip().upper()}"


class OperatorConfirmationProof(BaseModel):
    """Proof of interactive human operator confirmation captured over a real TTY."""

    challenge_code: str = Field(min_length=6, max_length=32)
    confirmation_phrase: str = Field(min_length=10, max_length=128)
    tty_verified: bool
    pin_verified: bool = False
    verification_strength: Literal[
        "interactive_tty_challenge",
        "interactive_tty_challenge_plus_pin",
    ]
    confirmed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FieldApprovalRecord(BaseModel):
    """Out-of-band single-use expiring approval bound to device(s), hash, and commands."""

    approval_id: str
    target_kind: Literal["staged_change", "batch_plan"]
    target_id: str
    device_scope: list[str]
    content_hash: str
    commands_sha256: str
    highest_risk: str
    lockout_acknowledged: bool = False
    tty_verified: bool = True
    pin_verified: bool = False
    verification_strength: Literal[
        "interactive_tty_challenge",
        "interactive_tty_challenge_plus_pin",
    ] = "interactive_tty_challenge"
    approver: str
    os_user: str
    issued_at: datetime
    expires_at: datetime
    token_hash: str
    status: Literal["active", "consumed", "revoked", "expired"] = "active"
    consumed_at: datetime | None = None
    consumed_by: str | None = None
    record_hmac: str | None = None


class IssuedFieldApproval(BaseModel):
    """One-time out-of-band approval payload returned by `nea approve`."""

    record: FieldApprovalRecord
    approval_token: str


def _compute_approval_record_hmac(record: FieldApprovalRecord, key: bytes) -> str:
    canonical = "|".join(
        [
            record.approval_id,
            record.target_kind,
            record.target_id,
            ",".join(record.device_scope),
            record.content_hash,
            record.commands_sha256,
            record.highest_risk,
            str(record.lockout_acknowledged).lower(),
            record.approver,
            record.os_user,
            record.issued_at.isoformat(),
            record.expires_at.isoformat(),
            record.token_hash,
            record.status,
            record.verification_strength,
        ]
    )
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _assert_safe_record_id(value: str, *, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValidationError(f"Invalid {label}: '{value}'")
    return cleaned


def _validate_human_approver(approver: str) -> str:
    cleaned = approver.strip()
    if len(cleaned) < 2 or cleaned.lower() in _AUTOMATED_APPROVERS:
        raise ValidationError(
            "Out-of-band field approval requires a non-automated human approver identity"
        )
    return cleaned


def _hash_approval_token(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def _compute_commands_sha256_for_change(staged: StagedChangeRecord) -> str:
    payload = {
        "device": staged.device_name,
        "vendor": staged.vendor,
        "commands": staged.commands,
        "verify_commands": staged.verify_commands,
        "diff_hash": staged.diff_hash,
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _compute_commands_sha256_for_plan(
    plan: BatchStagedPlan,
    staged_records: Sequence[StagedChangeRecord],
) -> str:
    manifest_file = Path(plan.manifest_path)
    if not manifest_file.is_file():
        raise ApprovalInvalidatedError(
            f"Referenced batch manifest missing on disk: {plan.manifest_path}"
        )
    manifest_sha256 = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
    payload = {
        "execution_order": list(plan.execution_order),
        "manifest_sha256": manifest_sha256,
        "steps": [
            {
                "change_id": s.change_id,
                "device": s.device_name,
                "vendor": s.vendor,
                "commands": s.commands,
                "verify_commands": s.verify_commands,
                "diff_hash": s.diff_hash,
            }
            for s in staged_records
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _default_transport_builder(config: ConnectionConfig) -> DeviceTransport:
    if config.transport_type == TransportType.SERIAL:
        return SerialTransport(config)
    return SshTransport(config)


_MAX_CONFIG_FILE_BYTES = 2_000_000


class FieldOperationsService:
    """Shared Layer 3 service powering NEA Field MCP Server and Offline CLI `nea`."""

    def __init__(
        self,
        *,
        runtime_dir: Path,
        inventory: FieldDeviceInventory,
        vault_service: CredentialVaultService,
        redactor: SecretRedactor,
        driver_registry: DriverRegistry,
        capability_registry: CapabilityRegistry,
        session_manager: ConnectionSessionManager,
        audit_service: AuditLogService | None = None,
        transport_factory: Callable[[ConnectionConfig], DeviceTransport] | None = None,
        allowed_file_roots: Sequence[Path] | None = None,
        approval_signing_key: bytes | None = None,
    ) -> None:
        self._runtime_dir = runtime_dir
        self._inventory = inventory
        self._vault = vault_service
        self._redactor = redactor
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._audit = audit_service
        self._transport_factory = transport_factory or _default_transport_builder
        self._allowed_file_roots: tuple[Path, ...] | None = (
            tuple(r.resolve() for r in allowed_file_roots)
            if allowed_file_roots is not None
            else None
        )
        self._approval_signing_key = approval_signing_key
        self._guard = ReadOnlyCommandGuard()
        self._lockout = AntiLockoutAnalyzer()
        self._jump = SshJumpExecutor(redactor=redactor, guard=self._guard)

        self._staged_dir = runtime_dir / "staged_changes"
        self._plans_dir = runtime_dir / "batch_plans"
        self._approvals_dir = runtime_dir / "field_approvals"
        self._backups_dir = runtime_dir / "backups" / "field"
        self._triage_dir = runtime_dir / "triage"

    def set_operator_approval_pin(self, pin: str, *, actor: str) -> None:
        """Store PBKDF2-hashed interactive operator approval PIN in the Credential Vault."""
        human = _validate_human_approver(actor)
        self._redactor.register_secret(pin.strip())
        encoded = hash_operator_pin(pin)
        self._vault.store_credential(
            CredentialStoreRequest(
                vault_key=_OPERATOR_PIN_VAULT_KEY,
                scope="approval",
                secret_value=SecretStr(encoded),
                username_hint=human,
            )
        )
        if self._audit is not None:
            self._audit.record(
                actor=human,
                action="field.approval.pin_configured",
                resource_type="operator_pin",
                resource_id=_OPERATOR_PIN_VAULT_KEY,
                outcome="success",
                details={"os_user": getpass.getuser()},
            )

    def has_operator_approval_pin(self) -> bool:
        """Return True if an operator approval PIN hash is enrolled in the Credential Vault."""
        try:
            _ = self._vault.retrieve_secret(_OPERATOR_PIN_VAULT_KEY)
            return True
        except NotFoundError:
            return False

    def verify_operator_approval_pin(self, pin: str) -> bool:
        """Check whether ``pin`` matches the stored PBKDF2-HMAC-SHA256 approval PIN."""
        self._redactor.register_secret(pin.strip())
        try:
            encoded = self._vault.retrieve_secret(_OPERATOR_PIN_VAULT_KEY)
        except NotFoundError:
            return False
        return verify_operator_pin(pin, encoded)

    def issue_approval(
        self,
        *,
        target_kind: Literal["staged_change", "batch_plan"],
        target_id: str,
        expected_hash: str,
        approver: str,
        ttl_minutes: int = 15,
        acknowledge_lockout_risk: bool = False,
        confirmation_proof: OperatorConfirmationProof | None = None,
        require_pin: bool = False,
    ) -> IssuedFieldApproval:
        """Issue an out-of-band single-use expiring approval token after TTY confirmation."""
        human = _validate_human_approver(approver)
        if ttl_minutes < 1 or ttl_minutes > 120:
            raise ValidationError("Approval TTL must be between 1 and 120 minutes")
        safe_target_id = _assert_safe_record_id(target_id, label="target_id")

        def _deny_issue(reason: str, exc_cls: type[Exception], msg: str) -> None:
            if self._audit is not None:
                self._audit.record(
                    actor=human,
                    action="field.approval.denied",
                    resource_type=target_kind,
                    resource_id=safe_target_id,
                    outcome="denied",
                    details={"reason": reason},
                )
            raise exc_cls(msg)

        if target_kind == "staged_change":
            staged = self._load_staged(safe_target_id)
            if staged.status != "staged":
                raise ApprovalInvalidatedError(
                    f"Staged change '{safe_target_id}' has status '{staged.status}', cannot approve"
                )
            if not staged.commands:
                raise ValidationError(
                    f"Staged change '{safe_target_id}' has zero commands; empty approval blocked"
                )
            if not hmac.compare_digest(expected_hash.strip(), staged.diff_hash):
                raise ApprovalInvalidatedError(
                    f"diff_hash mismatch while approving staged change '{safe_target_id}'"
                )
            if not self._drivers.has_driver(staged.vendor):
                raise ValidationError(
                    f"Cannot approve write for '{staged.device_name}': "
                    f"vendor '{staged.vendor}' driver is "
                    f"{VerificationStatus.NOT_IMPLEMENTED.value}."
                )
            if not staged.syntax_valid:
                raise ValidationError(
                    "Cannot approve invalid staged config: " + "; ".join(staged.syntax_errors)
                )
            device_scope = [staged.device_name]
            content_hash = staged.diff_hash
            commands_sha256 = _compute_commands_sha256_for_change(staged)
            highest_risk: str = staged.anti_lockout.risk_level
        else:
            plan = self._load_plan(safe_target_id)
            if not hmac.compare_digest(expected_hash.strip(), plan.plan_hash):
                raise ApprovalInvalidatedError(
                    f"plan_hash mismatch while approving batch plan '{safe_target_id}'"
                )
            live_staged = [self._load_staged(s.change_id) for s in plan.staged_changes]
            for live_item, snap_item in zip(live_staged, plan.staged_changes, strict=True):
                if (
                    live_item.status != "staged"
                    or not live_item.commands
                    or not hmac.compare_digest(live_item.diff_hash, snap_item.diff_hash)
                ):
                    raise ApprovalInvalidatedError(
                        f"Staged step '{live_item.change_id}' invalid or changed since plan stage"
                    )
                if not self._drivers.has_driver(live_item.vendor) or not live_item.syntax_valid:
                    raise ValidationError(
                        f"Batch step '{live_item.device_name}' is not eligible for write approval"
                    )
            device_scope = [s.device_name for s in live_staged]
            content_hash = plan.plan_hash
            commands_sha256 = _compute_commands_sha256_for_plan(plan, live_staged)
            highest_risk = plan.highest_risk

        if not device_scope:
            raise ValidationError("Approval must be bound to at least one concrete target device")

        if highest_risk in {"HIGH", "CRITICAL"} and not acknowledge_lockout_risk:
            raise ValidationError(
                f"Target '{safe_target_id}' has anti-lockout risk '{highest_risk}'; "
                "re-run with explicit acknowledge_lockout_risk (--ack-lockout)."
            )

        if confirmation_proof is None:
            _deny_issue(
                "missing_confirmation_proof",
                ApprovalRequiredError,
                "issue_approval requires an interactive OperatorConfirmationProof; "
                "non-interactive or boolean confirmation is denied.",
            )
        assert confirmation_proof is not None
        if not confirmation_proof.tty_verified:
            _deny_issue(
                "non_interactive_tty",
                ApprovalRequiredError,
                "Operator confirmation requires an interactive TTY session.",
            )
        now = datetime.now(UTC)
        if abs((now - confirmation_proof.confirmed_at).total_seconds()) > 300:
            _deny_issue(
                "stale_confirmation_proof",
                ApprovalInvalidatedError,
                "Interactive confirmation proof expired (>300s old); re-confirm.",
            )
        expected_phrase = format_approval_challenge_phrase(
            content_hash, confirmation_proof.challenge_code
        )
        if not hmac.compare_digest(confirmation_proof.confirmation_phrase.strip(), expected_phrase):
            _deny_issue(
                "challenge_phrase_mismatch",
                ApprovalInvalidatedError,
                "Interactive confirmation phrase does not match challenge bound to content hash.",
            )
        pin_enforced = require_pin or self.has_operator_approval_pin()
        if pin_enforced and not confirmation_proof.pin_verified:
            _deny_issue(
                "missing_operator_pin",
                ApprovalRequiredError,
                "Enrolled operator approval PIN verification is required before issuing approval.",
            )

        raw_token = f"nea-apr-{secrets.token_urlsafe(24)}"
        self._redactor.register_secret(raw_token)
        record = FieldApprovalRecord(
            approval_id=str(uuid.uuid4()),
            target_kind=target_kind,
            target_id=safe_target_id,
            device_scope=device_scope,
            content_hash=content_hash,
            commands_sha256=commands_sha256,
            highest_risk=highest_risk,
            lockout_acknowledged=(
                acknowledge_lockout_risk or highest_risk not in {"HIGH", "CRITICAL"}
            ),
            tty_verified=confirmation_proof.tty_verified,
            pin_verified=confirmation_proof.pin_verified,
            verification_strength=confirmation_proof.verification_strength,
            approver=human,
            os_user=getpass.getuser(),
            issued_at=now,
            expires_at=now + timedelta(minutes=ttl_minutes),
            token_hash=_hash_approval_token(raw_token),
        )
        self._save_approval(record)
        if self._audit is not None:
            self._audit.record(
                actor=human,
                action="field.approval.issued",
                resource_type=target_kind,
                resource_id=safe_target_id,
                outcome="success",
                details={
                    "approval_id": record.approval_id,
                    "device_scope": device_scope,
                    "content_hash": content_hash,
                    "commands_sha256": commands_sha256,
                    "highest_risk": highest_risk,
                    "lockout_acknowledged": record.lockout_acknowledged,
                    "verification_strength": record.verification_strength,
                    "expires_at": record.expires_at.isoformat(),
                    "os_user": record.os_user,
                },
            )
        return IssuedFieldApproval(record=record, approval_token=raw_token)

    def _consume_approval(
        self,
        *,
        approval_id: str | None,
        approval_token: str | None,
        target_kind: Literal["staged_change", "batch_plan"],
        target_id: str,
        device_scope: list[str],
        content_hash: str,
        commands_sha256: str,
        highest_risk: str,
        consumer_actor: str,
    ) -> FieldApprovalRecord:
        if approval_token:
            self._redactor.register_secret(approval_token.strip())

        def _deny(reason: str, exc_cls: type[Exception], msg: str) -> None:
            if self._audit is not None:
                self._audit.record(
                    actor=consumer_actor,
                    action="field.approval.denied",
                    resource_type=target_kind,
                    resource_id=target_id,
                    outcome="denied",
                    details={"approval_id": approval_id, "reason": reason},
                )
            raise exc_cls(msg)

        if not approval_id or not approval_token:
            _deny(
                "missing_approval_token",
                ApprovalRequiredError,
                f"Live execution of {target_kind} '{target_id}' requires out-of-band "
                "approval_id and approval_token from 'nea approve'; boolean "
                "confirmed_by_human cannot authorize MCP writes.",
            )
        assert approval_id is not None and approval_token is not None
        safe_id = _assert_safe_record_id(approval_id, label="approval_id")
        path = self._approvals_dir / f"{safe_id}.json"
        if not path.is_file():
            _deny(
                "approval_not_found",
                ApprovalRequiredError,
                f"Out-of-band approval '{safe_id}' not found",
            )
        record = FieldApprovalRecord.model_validate_json(path.read_text(encoding="utf-8"))
        if self._approval_signing_key is not None:
            expected_sig = _compute_approval_record_hmac(record, self._approval_signing_key)
            if not record.record_hmac or not hmac.compare_digest(
                record.record_hmac.lower(), expected_sig
            ):
                _deny(
                    "approval_record_tampered",
                    ApprovalInvalidatedError,
                    f"Approval record '{safe_id}' failed integrity HMAC verification",
                )
        if record.status != "active":
            _deny(
                f"approval_already_{record.status}",
                ApprovalInvalidatedError,
                f"Approval '{safe_id}' is '{record.status}' and cannot be replayed",
            )
        now = datetime.now(UTC)
        if now > record.expires_at:
            record.status = "expired"
            self._save_approval(record)
            _deny(
                "approval_expired",
                ApprovalInvalidatedError,
                f"Approval '{safe_id}' expired at {record.expires_at.isoformat()}",
            )
        if not hmac.compare_digest(_hash_approval_token(approval_token), record.token_hash):
            _deny(
                "invalid_approval_token",
                ApprovalInvalidatedError,
                f"Invalid approval_token for approval '{safe_id}'",
            )
        if (
            record.target_kind != target_kind
            or record.target_id != target_id
            or record.device_scope != device_scope
        ):
            _deny(
                "approval_scope_mismatch",
                ApprovalInvalidatedError,
                f"Approval '{safe_id}' is not bound to '{target_id}' or {device_scope}",
            )
        if not (
            hmac.compare_digest(record.content_hash, content_hash)
            and hmac.compare_digest(record.commands_sha256, commands_sha256)
        ):
            _deny(
                "approval_content_tampered",
                ApprovalInvalidatedError,
                f"Approval '{safe_id}' invalidated because hash or commands changed",
            )
        if highest_risk in {"HIGH", "CRITICAL"} and not record.lockout_acknowledged:
            _deny(
                "lockout_risk_unacknowledged",
                ApprovalInvalidatedError,
                f"Approval '{safe_id}' lacks anti-lockout risk acknowledgment",
            )

        record.status = "consumed"
        record.consumed_at = now
        record.consumed_by = consumer_actor
        self._save_approval(record)
        if self._audit is not None:
            self._audit.record(
                actor=consumer_actor,
                action="field.approval.consumed",
                resource_type=target_kind,
                resource_id=target_id,
                outcome="success",
                details={
                    "approval_id": record.approval_id,
                    "approver": record.approver,
                    "device_scope": record.device_scope,
                    "content_hash": record.content_hash,
                },
            )
        return record

    def list_com_ports(self) -> list[SerialPortInfo]:
        """Enumerate Windows COM ports and identify busy terminal emulator locks."""
        return detect_windows_com_ports()

    def list_devices(
        self,
        *,
        floor: str | None = None,
        vendor: str | None = None,
        role: str | None = None,
    ) -> list[FieldDeviceRecord]:
        """List registered personal field devices from `.runtime/devices.yaml`."""
        return self._inventory.list_devices(floor=floor, vendor=vendor, role=role)

    def upsert_device(self, record: FieldDeviceRecord) -> FieldDeviceRecord:
        """Create or update personal device metadata without plaintext credentials."""
        return self._inventory.upsert_device(record)

    def run_show(
        self,
        commands: list[str],
        *,
        device_name: str | None = None,
        com_port: str | None = None,
        baudrate: int | None = None,
        vendor: str = "auto",
        username: str | None = None,
        vault_key: str | None = None,
        prefer_serial: bool = False,
    ) -> list[CommandResult]:
        """Run strictly read-only CLI commands via SSH or Serial Console and redact outputs."""
        if not commands:
            raise ValidationError("run_show requires at least one read-only command")

        resolved_vendor = (vendor or "auto").strip().lower()
        cfg, resolved_vendor, enable_key = self._resolve_target(
            device_name=device_name,
            com_port=com_port,
            baudrate=baudrate,
            vendor=resolved_vendor,
            username=username,
            vault_key=vault_key,
            prefer_serial=prefer_serial,
        )
        for cmd in commands:
            self._guard.assert_read_only(cmd, vendor=resolved_vendor)

        transport, secret, en_secret = self._open_transport(cfg, enable_key=enable_key)
        self._redactor.register_secret(secret)
        self._redactor.register_secret(en_secret)
        try:
            if isinstance(transport, SerialTransport) and resolved_vendor != "auto":
                transport.disable_paging(resolved_vendor)
            results: list[CommandResult] = []
            for cmd in commands:
                res = transport.send_command(cmd)
                results.append(
                    res.model_copy(update={"output": self._redactor.redact_text(res.output)})
                )
            return results
        finally:
            transport.disconnect()

    def ssh_jump_show(
        self,
        *,
        target_host: str,
        commands: list[str],
        parent_device: str | None = None,
        com_port: str | None = None,
        baudrate: int | None = None,
        target_username: str = "admin",
        target_vault_key: str | None = None,
        target_vendor: str = "auto",
        parent_vendor: str = "cisco",
    ) -> SshJumpResult:
        """Execute read-only checks on a neighbor host by jumping over an active Core session."""
        cfg, p_vendor, enable_key = self._resolve_target(
            device_name=parent_device,
            com_port=com_port,
            baudrate=baudrate,
            vendor=parent_vendor,
            username=None,
            vault_key=None,
            prefer_serial=com_port is not None,
        )
        transport, _secret, _en = self._open_transport(cfg, enable_key=enable_key)
        target_secret = (
            self._vault.retrieve_secret(target_vault_key) if target_vault_key else None
        )
        try:
            channel: InteractiveJumpChannel
            if isinstance(transport, SerialTransport):
                channel = SerialJumpChannel(transport)
            elif isinstance(transport, SshTransport) and isinstance(
                transport._backend, NetmikoSshBackend
            ):
                channel = NetmikoJumpChannel(transport._backend)
            else:
                raise ValidationError(
                    "Active parent transport does not expose an interactive channel for SSH jump"
                )
            req = SshJumpRequest(
                target_host=target_host,
                username=target_username,
                parent_vendor=p_vendor if p_vendor != "auto" else parent_vendor,
                target_vendor=target_vendor,
                commands=commands,
            )
            return self._jump.execute_jump(channel, req, secret=target_secret)
        finally:
            transport.disconnect()

    def get_running_config(
        self,
        *,
        device_name: str | None = None,
        com_port: str | None = None,
        baudrate: int | None = None,
        vendor: str = "auto",
    ) -> str:
        """Fetch and redact the current running/exported device configuration."""
        cfg, resolved_vendor, _en = self._resolve_target(
            device_name=device_name,
            com_port=com_port,
            baudrate=baudrate,
            vendor=vendor,
            username=None,
            vault_key=None,
            prefer_serial=com_port is not None,
        )
        target_vendor = resolved_vendor if resolved_vendor != "auto" else "cisco"
        cmd = _RUNNING_CONFIG_CMD.get(target_vendor, "show running-config")
        results = self.run_show(
            [cmd],
            device_name=device_name,
            com_port=com_port,
            baudrate=baudrate,
            vendor=target_vendor,
            prefer_serial=cfg.transport_type == TransportType.SERIAL,
        )
        return results[0].output if results else ""

    def triage_device(
        self,
        *,
        device_name: str | None = None,
        com_port: str | None = None,
        baudrate: int | None = None,
        vendor: str = "auto",
        save_markdown: bool = True,
    ) -> TriageReport:
        """Run L1-L4 show command bundle, flag anomalies, extract neighbors & save report."""
        cfg, resolved_vendor, enable_key = self._resolve_target(
            device_name=device_name,
            com_port=com_port,
            baudrate=baudrate,
            vendor=vendor,
            username=None,
            vault_key=None,
            prefer_serial=com_port is not None,
        )
        target_label = device_name or (cfg.serial_port or cfg.host or "unknown")
        transport, secret, en_secret = self._open_transport(cfg, enable_key=enable_key)
        self._redactor.register_secret(secret)
        self._redactor.register_secret(en_secret)

        outputs: list[CommandResult] = []
        detected = resolved_vendor
        try:
            if detected in {"auto", "unknown"}:
                probe_res = transport.send_command("show version")
                cleaned_probe = self._redactor.redact_text(probe_res.output)
                detected = detect_vendor_from_text(cleaned_probe)
                if detected == "unknown":
                    detected = "cisco"
                outputs.append(probe_res.model_copy(update={"output": cleaned_probe}))
            if isinstance(transport, SerialTransport):
                transport.disable_paging(detected)

            bundle = _TRIAGE_BUNDLES.get(detected, _TRIAGE_BUNDLES["cisco"])
            already = {r.command.lower() for r in outputs}
            for cmd in bundle:
                if cmd.lower() in already:
                    continue
                self._guard.assert_read_only(cmd, vendor=detected)
                try:
                    res = transport.send_command(cmd)
                    outputs.append(
                        res.model_copy(update={"output": self._redactor.redact_text(res.output)})
                    )
                except Exception as exc:  # noqa: BLE001
                    outputs.append(
                        CommandResult(
                            command=cmd,
                            output=self._redactor.redact_text(f"Command failed/unsupported: {exc}"),
                            success=False,
                            exit_code=1,
                            transport_type=cfg.transport_type,
                        )
                    )
        finally:
            transport.disconnect()

        findings, neighbor_ips = self._analyze_triage_outputs(outputs)
        if neighbor_ips:
            guidance = (
                "Detected neighbor management IP(s): "
                + ", ".join(neighbor_ips)
                + ". Next: run SSH direct or `nea_ssh_jump_show` to inspect downstream floors."
            )
        else:
            guidance = (
                "No reachable CDP/LLDP neighbor IP found in outputs; inspect link/err-disabled "
                "findings above and move the console cable directly to the suspected floor switch."
            )

        report_path: str | None = None
        if save_markdown:
            self._triage_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", target_label)
            out_file = self._triage_dir / f"triage_{safe_name}_{stamp}.md"
            out_file.write_text(
                self._format_triage_markdown(
                    target=target_label,
                    vendor=detected,
                    findings=findings,
                    neighbor_ips=neighbor_ips,
                    guidance=guidance,
                    outputs=outputs,
                ),
                encoding="utf-8",
            )
            report_path = str(out_file)

        return TriageReport(
            target=target_label,
            detected_vendor=detected,
            commands_run=[o.command for o in outputs],
            findings=findings,
            neighbor_ips=neighbor_ips,
            next_hop_guidance=guidance,
            command_outputs=outputs,
            report_path=report_path,
        )

    def backup_config(self, device_name: str, *, kind: str = "manual") -> FieldBackupDTO:
        """Fetch live running config from device, redact secrets, and save with SHA-256."""
        dev = self._inventory.get_device(device_name)
        text = self.get_running_config(device_name=dev.name, vendor=dev.vendor)
        return self._save_backup_text(dev.name, dev.vendor, text, kind=kind)

    def list_backups(self, device_name: str | None = None) -> list[FieldBackupDTO]:
        """List stored field backups sorted newest first."""
        if not self._backups_dir.is_dir():
            return []
        results: list[FieldBackupDTO] = []
        target_dirs = (
            [self._backups_dir / device_name]
            if device_name
            else [p for p in self._backups_dir.iterdir() if p.is_dir()]
        )
        for d in target_dirs:
            if not d.is_dir():
                continue
            for cfg_file in d.glob("*.cfg"):
                meta_file = cfg_file.with_suffix(".json")
                if meta_file.is_file():
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    results.append(FieldBackupDTO.model_validate(meta))
        results.sort(key=lambda b: b.created_at, reverse=True)
        return results

    def diff_configs(
        self,
        *,
        left_text: str | None = None,
        right_text: str | None = None,
        left_path: str | None = None,
        right_path: str | None = None,
        label_left: str = "before",
        label_right: str = "after",
    ) -> dict[str, Any]:
        """Compute redacted unified diff and SHA-256 digest between two configs or files."""
        src_left = (
            self._read_safe_text_file(left_path) if left_path else (left_text or "")
        )
        src_right = (
            self._read_safe_text_file(right_path) if right_path else (right_text or "")
        )
        safe_left = self._redactor.redact_text(src_left)
        safe_right = self._redactor.redact_text(src_right)
        diff_lines = list(
            difflib.unified_diff(
                safe_left.splitlines(keepends=True),
                safe_right.splitlines(keepends=True),
                fromfile=label_left,
                tofile=label_right,
            )
        )
        diff_text = "".join(diff_lines)
        return {
            "has_changes": bool(diff_text.strip()),
            "diff_text": diff_text,
            "diff_hash": hashlib.sha256(diff_text.encode("utf-8")).hexdigest(),
        }

    def stage_config(
        self,
        device_name: str,
        *,
        commands: list[str] | None = None,
        config_file: Path | str | None = None,
        current_config: str | None = None,
        verify_commands: list[str] | None = None,
        description: str = "",
        management_vlan: int | None = None,
    ) -> StagedChangeRecord:
        """Stage dynamic CLI commands or `.cfg` file, verify syntax, anti-lockout, and diff."""
        dev = self._inventory.get_device(device_name)
        lines: list[str] = []
        if config_file is not None:
            raw_text = self._read_safe_text_file(
                config_file,
                extra_allowed_roots=(Path(config_file).resolve().parent,)
                if self._allowed_file_roots is None
                else (),
            )
            lines = [ln.rstrip() for ln in raw_text.splitlines() if ln.strip()]
        elif commands:
            lines = [ln.rstrip() for ln in commands if ln.strip()]
        if not lines:
            raise ValidationError("stage_config requires non-empty 'commands' or 'config_file'")

        vendor = dev.vendor.strip().lower()
        profile = self._capabilities.resolve(vendor) if vendor != "auto" else None
        driver_status = (
            profile.verification_status.value
            if profile is not None
            else VerificationStatus.NOT_IMPLEMENTED.value
        )

        syntax_valid = False
        syntax_errors: list[str] = []
        if self._drivers.has_driver(vendor):
            driver = self._drivers.get_driver(vendor, session_manager=self._sessions)
            sres = driver.validate_vendor_syntax(lines)
            syntax_valid = sres.valid
            syntax_errors = list(sres.errors)
        else:
            syntax_errors = [
                f"Driver '{vendor}' is {VerificationStatus.NOT_IMPLEMENTED.value}; "
                "live apply is blocked."
            ]

        redacted_lines = [self._redactor.redact_text(ln) for ln in lines]
        proposed_text = "\n".join(redacted_lines) + "\n"
        baseline = self._redactor.redact_text(current_config or "")
        diff_info = self.diff_configs(
            left_text=baseline,
            right_text=proposed_text,
            label_left=f"{dev.name}:running",
            label_right=f"{dev.name}:staged",
        )
        anti_lockout = self._lockout.analyze(
            redacted_lines,
            vendor=vendor,
            management_vlan=management_vlan if management_vlan is not None else dev.management_vlan,
        )

        safe_verify = list(verify_commands or [])
        for vcmd in safe_verify:
            self._guard.assert_read_only(vcmd, vendor=vendor)

        record = StagedChangeRecord(
            change_id=str(uuid.uuid4()),
            device_name=dev.name,
            vendor=vendor,
            driver_status=driver_status,
            description=description,
            commands=redacted_lines,
            diff_text=str(diff_info["diff_text"]),
            diff_hash=str(diff_info["diff_hash"]),
            syntax_valid=syntax_valid,
            syntax_errors=syntax_errors,
            anti_lockout=anti_lockout,
            verify_commands=safe_verify,
            status="staged",
        )
        self._save_staged(record)
        return record

    def apply_staged_config(
        self,
        change_id: str,
        *,
        confirm_diff_hash: str,
        confirmed_by_human: bool = False,
        approval_id: str | None = None,
        approval_token: str | None = None,
        require_approval_token: bool = False,
        actor: str = "field_operator",
        enable_safety_timer: bool = False,
        safety_timer_minutes: int = 10,
        run_backup: bool = True,
        save_config: bool = True,
        prefer_serial: bool = False,
    ) -> ApplyStagedResult:
        """Apply a staged configuration after hash-bound approval and pre-change backup."""
        staged = self._load_staged(change_id)
        if staged.status == "applied":
            raise ApprovalInvalidatedError(
                f"Staged change '{change_id}' was already applied; stage a new change first"
            )
        use_token_gate = (
            require_approval_token or approval_id is not None or approval_token is not None
        )
        if require_approval_token and (not approval_id or not approval_token):
            self._consume_approval(
                approval_id=approval_id,
                approval_token=approval_token,
                target_kind="staged_change",
                target_id=staged.change_id,
                device_scope=[staged.device_name],
                content_hash=staged.diff_hash,
                commands_sha256=_compute_commands_sha256_for_change(staged),
                highest_risk=staged.anti_lockout.risk_level,
                consumer_actor=actor,
            )
        if not hmac.compare_digest(confirm_diff_hash.strip(), staged.diff_hash):
            raise ApprovalInvalidatedError(
                f"diff_hash mismatch for staged change '{change_id}'; inspect latest diff first"
            )
        if not self._drivers.has_driver(staged.vendor):
            raise ValidationError(
                f"Cannot apply staged config to '{staged.device_name}': "
                f"vendor '{staged.vendor}' driver is {VerificationStatus.NOT_IMPLEMENTED.value}."
            )
        if not staged.syntax_valid:
            raise ValidationError(
                "Staged config failed driver syntax validation: " + "; ".join(staged.syntax_errors)
            )
        consumed_approval: FieldApprovalRecord | None = None
        if use_token_gate:
            consumed_approval = self._consume_approval(
                approval_id=approval_id,
                approval_token=approval_token,
                target_kind="staged_change",
                target_id=staged.change_id,
                device_scope=[staged.device_name],
                content_hash=staged.diff_hash,
                commands_sha256=_compute_commands_sha256_for_change(staged),
                highest_risk=staged.anti_lockout.risk_level,
                consumer_actor=actor,
            )
        elif not confirmed_by_human:
            raise ApprovalRequiredError(
                f"Staged change '{change_id}' requires explicit confirmed_by_human=True"
            )

        dev = self._inventory.get_device(staged.device_name)
        cfg = self._inventory.to_connection_config(dev.name, prefer_serial=prefer_serial)
        enable_secret = (
            self._vault.retrieve_secret(dev.enable_vault_key) if dev.enable_vault_key else None
        )

        transport: DeviceTransport | None = None
        backup_dto: FieldBackupDTO | None = None
        verify_results: list[CommandResult] = []
        saved = False
        stage_reached = "connect"
        try:
            transport, secret, en_sec = self._open_transport(cfg, enable_key=dev.enable_vault_key)
            self._redactor.register_secret(secret)
            self._redactor.register_secret(en_sec or enable_secret)

            if run_backup:
                stage_reached = "pre_backup"
                cfg_cmd = _RUNNING_CONFIG_CMD.get(staged.vendor, "show running-config")
                pre_cfg = transport.send_command(cfg_cmd).output
                backup_dto = self._save_backup_text(
                    dev.name,
                    staged.vendor,
                    pre_cfg,
                    kind=f"pre_{staged.change_id[:8]}",
                )

            if enable_safety_timer and staged.vendor in _SAFETY_TIMER_CMD:
                stage_reached = "safety_timer"
                timer_cmds = [
                    tpl.format(minutes=safety_timer_minutes, seconds=safety_timer_minutes * 60)
                    for tpl in _SAFETY_TIMER_CMD[staged.vendor]
                ]
                for tcmd in timer_cmds:
                    if staged.vendor == "cisco":
                        transport.send_command(tcmd)
                    else:
                        transport.send_config_commands([tcmd])

            stage_reached = "config_push"
            transport.send_config_commands(staged.commands)

            if save_config and staged.vendor in _SAVE_CONFIG_CMD:
                stage_reached = "save_config"
                transport.send_command(_SAVE_CONFIG_CMD[staged.vendor])
                saved = True

            if enable_safety_timer and staged.vendor == "cisco":
                transport.send_command("reload cancel")

            stage_reached = "verify"
            for vcmd in staged.verify_commands:
                self._guard.assert_read_only(vcmd, vendor=staged.vendor)
                vres = transport.send_command(vcmd)
                verify_results.append(
                    vres.model_copy(update={"output": self._redactor.redact_text(vres.output)})
                )

            staged.status = "applied"
            self._save_staged(staged)
            if self._audit is not None:
                self._audit.record(
                    actor=actor,
                    action="field.config.applied",
                    resource_type="field_device",
                    resource_id=dev.name,
                    outcome="success",
                    details={
                        "change_id": staged.change_id,
                        "diff_hash": staged.diff_hash,
                        "command_count": len(staged.commands),
                        "backup_sha256": backup_dto.sha256 if backup_dto else None,
                        "safety_timer_enabled": enable_safety_timer,
                        "approval_id": consumed_approval.approval_id if consumed_approval else None,
                        "approver": consumed_approval.approver if consumed_approval else actor,
                    },
                )
            return ApplyStagedResult(
                change_id=staged.change_id,
                device_name=dev.name,
                vendor=staged.vendor,
                diff_hash=staged.diff_hash,
                backup_path=backup_dto.file_path if backup_dto else None,
                backup_sha256=backup_dto.sha256 if backup_dto else None,
                applied_command_count=len(staged.commands),
                saved=saved,
                verify_results=verify_results,
                status="applied",
            )
        except Exception as exc:
            staged.status = "failed"
            self._save_staged(staged)
            safe_err = self._redactor.redact_text(str(exc))
            if self._audit is not None:
                self._audit.record(
                    actor=actor,
                    action="field.config.failed",
                    resource_type="field_device",
                    resource_id=dev.name,
                    outcome="failure",
                    details={
                        "change_id": staged.change_id,
                        "stage_reached": stage_reached,
                        "error_type": type(exc).__name__,
                        "backup_path": backup_dto.file_path if backup_dto else None,
                        "backup_sha256": backup_dto.sha256 if backup_dto else None,
                        "safety_timer_enabled": enable_safety_timer,
                        "approval_id": consumed_approval.approval_id if consumed_approval else None,
                        "error": safe_err,
                    },
                )
            raise ValidationError(
                f"Apply failed on '{dev.name}' during {stage_reached}: {safe_err}"
            ) from exc
        finally:
            if transport is not None:
                transport.disconnect()

    def stage_batch_plan(self, manifest_path: Path | str) -> BatchStagedPlan:
        """Parse multi-floor YAML manifest, validate DAG ordering, and stage each device."""
        mpath = Path(manifest_path).resolve()
        if not mpath.is_file():
            raise NotFoundError(f"Deployment manifest not found: {mpath}")
        raw = yaml.safe_load(self._read_safe_text_file(mpath))
        manifest = BatchDeployManifest.model_validate(raw)

        nodes = [
            DependencyTaskNode(
                task_id=step.step_id,
                device_id=step.device_name,
                name=f"{step.step_id}:{step.device_name}",
                depends_on=list(step.depends_on),
                idempotency_key=f"batch-{step.step_id}",
            )
            for step in manifest.steps
        ]
        graph = DependencyGraph(nodes)
        ordered_ids = [n.task_id for n in graph.topological_order()]
        steps_by_id = {step.step_id: step for step in manifest.steps}
        manifest_dir = mpath.parent.resolve()

        staged_changes: list[StagedChangeRecord] = []
        for sid in ordered_ids:
            step = steps_by_id[sid]
            cfg_path: Path | None = None
            if step.config_file:
                candidate = Path(step.config_file)
                resolved_cfg = (
                    candidate if candidate.is_absolute() else (manifest_dir / candidate)
                ).resolve()
                if not resolved_cfg.is_relative_to(manifest_dir):
                    raise AuthorizationError(
                        f"Manifest step '{sid}' config_file escapes manifest directory: "
                        f"{step.config_file}"
                    )
                cfg_path = resolved_cfg
            staged = self.stage_config(
                step.device_name,
                commands=step.commands or None,
                config_file=cfg_path,
                verify_commands=step.verify_commands or None,
                description=f"{manifest.name} [{sid}]",
            )
            staged_changes.append(staged)

        aggregate_input = "|".join(f"{s.device_name}:{s.diff_hash}" for s in staged_changes)
        plan_hash = hashlib.sha256(aggregate_input.encode("utf-8")).hexdigest()
        rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        highest_risk = "LOW"
        for st in staged_changes:
            if rank[st.anti_lockout.risk_level] > rank[highest_risk]:
                highest_risk = st.anti_lockout.risk_level

        plan = BatchStagedPlan(
            plan_id=str(uuid.uuid4()),
            name=manifest.name,
            manifest_path=str(mpath),
            execution_order=ordered_ids,
            staged_changes=staged_changes,
            plan_hash=plan_hash,
            highest_risk=highest_risk,
        )
        self._plans_dir.mkdir(parents=True, exist_ok=True)
        (self._plans_dir / f"{plan.plan_id}.json").write_text(
            plan.model_dump_json(indent=2),
            encoding="utf-8",
        )
        return plan

    def execute_batch_plan(
        self,
        plan_id: str,
        *,
        confirm_plan_hash: str,
        confirmed_by_human: bool = False,
        approval_id: str | None = None,
        approval_token: str | None = None,
        require_approval_token: bool = False,
        actor: str = "field_operator",
        dry_run: bool = False,
    ) -> BatchExecutionReport:
        """Execute a staged multi-floor plan in DAG order, blocking dependents on failure."""
        plan = self._load_plan(plan_id)
        consumed_batch_approval: FieldApprovalRecord | None = None

        if not dry_run:
            live_staged = [self._load_staged(s.change_id) for s in plan.staged_changes]
            if any(s.status == "applied" for s in live_staged):
                raise ApprovalInvalidatedError(
                    f"Batch plan '{plan_id}' contains already-applied step(s); re-stage first"
                )
            live_cmd_sha = _compute_commands_sha256_for_plan(plan, live_staged)
            live_devices = [s.device_name for s in live_staged]
            use_token_gate = (
                require_approval_token or approval_id is not None or approval_token is not None
            )
            if require_approval_token and (not approval_id or not approval_token):
                self._consume_approval(
                    approval_id=approval_id,
                    approval_token=approval_token,
                    target_kind="batch_plan",
                    target_id=plan.plan_id,
                    device_scope=live_devices,
                    content_hash=plan.plan_hash,
                    commands_sha256=live_cmd_sha,
                    highest_risk=plan.highest_risk,
                    consumer_actor=actor,
                )
            if not hmac.compare_digest(confirm_plan_hash.strip(), plan.plan_hash):
                raise ApprovalInvalidatedError(
                    f"plan_hash mismatch for batch plan '{plan_id}'"
                )
            if use_token_gate:
                consumed_batch_approval = self._consume_approval(
                    approval_id=approval_id,
                    approval_token=approval_token,
                    target_kind="batch_plan",
                    target_id=plan.plan_id,
                    device_scope=live_devices,
                    content_hash=plan.plan_hash,
                    commands_sha256=live_cmd_sha,
                    highest_risk=plan.highest_risk,
                    consumer_actor=actor,
                )
            elif not confirmed_by_human:
                raise ApprovalRequiredError(
                    f"Batch plan '{plan_id}' requires confirmed_by_human=True"
                )

        manifest_raw = yaml.safe_load(Path(plan.manifest_path).read_text(encoding="utf-8"))
        manifest = BatchDeployManifest.model_validate(manifest_raw)
        steps_by_id = {s.step_id: s for s in manifest.steps}
        staged_by_id = dict(zip(plan.execution_order, plan.staged_changes, strict=True))

        graph = DependencyGraph(
            [
                DependencyTaskNode(
                    task_id=s.step_id,
                    device_id=s.device_name,
                    name=s.step_id,
                    depends_on=list(s.depends_on),
                    idempotency_key=f"{plan_id}:{s.step_id}",
                )
                for s in manifest.steps
            ]
        )

        results: list[BatchDeviceStepResult] = []
        blocked_set: set[str] = set()

        for node in graph.topological_order():
            sid = node.task_id
            staged = staged_by_id[sid]
            step_spec = steps_by_id[sid]

            if sid in blocked_set:
                results.append(
                    BatchDeviceStepResult(
                        step_id=sid,
                        device_name=staged.device_name,
                        status="BLOCKED",
                        change_id=staged.change_id,
                        diff_hash=staged.diff_hash,
                        detail=node.error_message or "Blocked by upstream failure",
                    )
                )
                continue

            if dry_run:
                ok_syntax = staged.syntax_valid and self._drivers.has_driver(staged.vendor)
                detail = (
                    f"Dry-run valid; risk={staged.anti_lockout.risk_level}"
                    if ok_syntax
                    else "; ".join(staged.syntax_errors)
                )
                results.append(
                    BatchDeviceStepResult(
                        step_id=sid,
                        device_name=staged.device_name,
                        status="DRY_RUN" if ok_syntax else "FAIL",
                        change_id=staged.change_id,
                        diff_hash=staged.diff_hash,
                        detail=detail,
                    )
                )
                continue

            try:
                apply_res = self.apply_staged_config(
                    staged.change_id,
                    confirm_diff_hash=staged.diff_hash,
                    confirmed_by_human=True,
                    require_approval_token=False,
                    actor=actor,
                    enable_safety_timer=step_spec.enable_safety_timer,
                )
                graph.mark_completed(sid)
                results.append(
                    BatchDeviceStepResult(
                        step_id=sid,
                        device_name=staged.device_name,
                        status="PASS",
                        change_id=staged.change_id,
                        diff_hash=staged.diff_hash,
                        backup_path=apply_res.backup_path,
                        verify_count=len(apply_res.verify_results),
                        detail=f"Applied {apply_res.applied_command_count} line(s)",
                    )
                )
            except Exception as exc:
                err_msg = self._redactor.redact_text(str(exc))
                newly_blocked = graph.mark_failed(sid, err_msg)
                blocked_set.update(newly_blocked)
                results.append(
                    BatchDeviceStepResult(
                        step_id=sid,
                        device_name=staged.device_name,
                        status="FAIL",
                        change_id=staged.change_id,
                        diff_hash=staged.diff_hash,
                        detail=err_msg,
                    )
                )

        passed = sum(1 for r in results if r.status == "PASS")
        failed = sum(1 for r in results if r.status == "FAIL")
        blocked = sum(1 for r in results if r.status == "BLOCKED")
        dry_cnt = sum(1 for r in results if r.status == "DRY_RUN")

        self._triage_dir.mkdir(parents=True, exist_ok=True)
        rep_path = self._triage_dir / f"deploy_{plan.plan_id[:8]}.md"
        rep_lines = [
            f"# Deployment Report: {plan.name}",
            "",
            f"- Plan ID: `{plan.plan_id}`",
            f"- Plan Hash: `{plan.plan_hash}`",
            f"- Dry Run: `{dry_run}`",
            f"- Summary: PASS={passed}, FAIL={failed}, BLOCKED={blocked}, DRY_RUN={dry_cnt}",
            "",
            "| Step | Device | Status | Backup | Detail |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in results:
            bkp = Path(r.backup_path).name if r.backup_path else "-"
            rep_lines.append(f"| {r.step_id} | {r.device_name} | {r.status} | {bkp} | {r.detail} |")
        rep_path.write_text("\n".join(rep_lines) + "\n", encoding="utf-8")

        if self._audit is not None:
            self._audit.record(
                actor=actor,
                action="field.batch.executed",
                resource_type="batch_plan",
                resource_id=plan.plan_id,
                outcome="success" if failed == 0 else "partial_failure",
                details={
                    "plan_hash": plan.plan_hash,
                    "dry_run": dry_run,
                    "approval_id": (
                        consumed_batch_approval.approval_id if consumed_batch_approval else None
                    ),
                    "approver": (
                        consumed_batch_approval.approver if consumed_batch_approval else actor
                    ),
                    "passed": passed,
                    "failed": failed,
                    "blocked": blocked,
                    "dry_run_count": dry_cnt,
                },
            )

        return BatchExecutionReport(
            plan_id=plan.plan_id,
            name=plan.name,
            plan_hash=plan.plan_hash,
            dry_run=dry_run,
            results=results,
            report_path=str(rep_path),
            passed_count=passed,
            failed_count=failed,
            blocked_count=blocked,
            dry_run_count=dry_cnt,
        )

    def rollback_or_guide(
        self,
        device_name: str,
        *,
        backup_path: str | None = None,
        has_oob: bool = False,
    ) -> RollbackGuideResult:
        """Provide latest verified backup SHA-256 and safe vendor rollback guidance."""
        dev = self._inventory.get_device(device_name)
        backups = self.list_backups(dev.name)
        chosen: FieldBackupDTO | None = backups[0] if backups else None
        if backup_path:
            for item in backups:
                if item.file_path == backup_path:
                    chosen = item
                    break

        safety_report = self._lockout.analyze([], vendor=dev.vendor)
        if dev.vendor == "cisco":
            cmds = [
                "show archive",
                "configure replace flash:archive-cfg-1.cfg force",
                "copy running-config startup-config",
            ]
        elif dev.vendor == "mikrotik":
            cmds = [
                "/system/backup/load name=nea-pre-change",
                "/interface/bridge/set bridge vlan-filtering=no  # emergency L2 access recovery",
            ]
        elif dev.vendor == "fortinet":
            cmds = ["execute config-transaction abort", "execute cfg reload"]
        else:
            cmds = [safety_report.recommended_safety_mechanism]

        manual_steps = [
            (
                "1. Verify latest backup SHA-256 "
                f"({chosen.sha256 if chosen else 'none captured yet'})."
            ),
            (
                "2. Connect physical USB-to-Serial console directly to the affected device "
                "if SSH dropped."
            ),
            "3. Inspect current state with read-only show commands before applying rollback lines.",
        ]
        return RollbackGuideResult(
            device_name=dev.name,
            vendor=dev.vendor,
            latest_backup_path=chosen.file_path if chosen else None,
            latest_backup_sha256=chosen.sha256 if chosen else None,
            has_oob=has_oob,
            safety_mechanism=safety_report.recommended_safety_mechanism,
            rollback_commands=cmds,
            manual_recovery_steps=manual_steps,
        )

    def _resolve_target(
        self,
        *,
        device_name: str | None,
        com_port: str | None,
        baudrate: int | None,
        vendor: str,
        username: str | None,
        vault_key: str | None,
        prefer_serial: bool,
    ) -> tuple[ConnectionConfig, str, str | None]:
        if device_name:
            dev = self._inventory.get_device(device_name)
            cfg = self._inventory.to_connection_config(dev.name, prefer_serial=prefer_serial)
            resolved_vendor = dev.vendor if vendor == "auto" else vendor
            return cfg, resolved_vendor, dev.enable_vault_key
        if com_port:
            effective_baud = (
                baudrate
                if baudrate is not None
                else default_baud_rate_for_vendor(vendor)
            )
            return (
                ConnectionConfig(
                    transport_type=TransportType.SERIAL,
                    serial_port=com_port,
                    baud_rate=effective_baud,
                    username=username,
                    credential_id=vault_key,
                    device_type_hint=None if vendor == "auto" else vendor,
                ),
                vendor,
                None,
            )
        raise ValidationError("Must specify either 'device_name' or 'com_port'")

    def _open_transport(
        self,
        cfg: ConnectionConfig,
        *,
        enable_key: str | None,
    ) -> tuple[DeviceTransport, str | None, str | None]:
        secret = self._vault.retrieve_secret(cfg.credential_id) if cfg.credential_id else None
        enable_secret = self._vault.retrieve_secret(enable_key) if enable_key else None
        transport = self._transport_factory(cfg)
        transport.connect(secret=secret, enable_secret=enable_secret)
        return transport, secret, enable_secret

    def _save_backup_text(
        self,
        device_name: str,
        vendor: str,
        content: str,
        *,
        kind: str,
    ) -> FieldBackupDTO:
        redacted = self._redactor.redact_text(content)
        digest = hashlib.sha256(redacted.encode("utf-8")).hexdigest()
        now = datetime.now(UTC)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        safe_dev = re.sub(r"[^a-zA-Z0-9_.-]+", "_", device_name)
        dev_dir = self._backups_dir / safe_dev
        dev_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = dev_dir / f"{stamp}_{kind}_{digest[:8]}.cfg"
        cfg_file.write_text(redacted, encoding="utf-8")
        dto = FieldBackupDTO(
            device_name=device_name,
            vendor=vendor,
            kind=kind,
            file_path=str(cfg_file),
            sha256=digest,
            size_bytes=len(redacted.encode("utf-8")),
            created_at=now,
        )
        cfg_file.with_suffix(".json").write_text(dto.model_dump_json(indent=2), encoding="utf-8")
        return dto

    def _save_staged(self, record: StagedChangeRecord) -> None:
        self._staged_dir.mkdir(parents=True, exist_ok=True)
        (self._staged_dir / f"{record.change_id}.json").write_text(
            record.model_dump_json(indent=2),
            encoding="utf-8",
        )

    def _read_safe_text_file(
        self,
        raw_path: Path | str,
        *,
        extra_allowed_roots: Sequence[Path] = (),
    ) -> str:
        target = Path(raw_path).resolve()
        if self._allowed_file_roots is not None:
            roots = (*self._allowed_file_roots, *(r.resolve() for r in extra_allowed_roots))
            if not any(target.is_relative_to(root) for root in roots):
                raise AuthorizationError(
                    f"File path '{raw_path}' escapes allowed NEA file roots"
                )
        if not target.is_file():
            raise NotFoundError(f"Referenced config file not found: {target}")
        if target.stat().st_size > _MAX_CONFIG_FILE_BYTES:
            raise ValidationError(
                f"Config file exceeds {_MAX_CONFIG_FILE_BYTES} byte safety limit: {target.name}"
            )
        return target.read_text(encoding="utf-8")

    def _load_staged(self, change_id: str) -> StagedChangeRecord:
        safe_id = _assert_safe_record_id(change_id, label="change_id")
        path = self._staged_dir / f"{safe_id}.json"
        if not path.is_file():
            raise NotFoundError(f"Staged change not found: {safe_id}")
        return StagedChangeRecord.model_validate_json(path.read_text(encoding="utf-8"))

    def _load_plan(self, plan_id: str) -> BatchStagedPlan:
        safe_id = _assert_safe_record_id(plan_id, label="plan_id")
        path = self._plans_dir / f"{safe_id}.json"
        if not path.is_file():
            raise NotFoundError(f"Staged batch plan not found: {safe_id}")
        return BatchStagedPlan.model_validate_json(path.read_text(encoding="utf-8"))

    def _save_approval(self, record: FieldApprovalRecord) -> None:
        self._approvals_dir.mkdir(parents=True, exist_ok=True)
        to_write = record
        if self._approval_signing_key is not None:
            to_write = record.model_copy(
                update={
                    "record_hmac": _compute_approval_record_hmac(record, self._approval_signing_key)
                }
            )
        (self._approvals_dir / f"{record.approval_id}.json").write_text(
            to_write.model_dump_json(indent=2),
            encoding="utf-8",
        )

    @staticmethod
    def _analyze_triage_outputs(
        outputs: list[CommandResult],
    ) -> tuple[list[TriageFinding], list[str]]:
        findings: list[TriageFinding] = []
        neighbor_ips: list[str] = []
        mgmt_ip_re = re.compile(
            r"(?:ip\s+address|management\s+address|ipv4\s+address)\s*[:=]\s*"
            r"(\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        )

        saw_neighbor_cmd = False
        saw_neighbor_entry = False

        for res in outputs:
            out = res.output
            lower = out.lower()
            cmd_lower = res.command.lower()

            for match in mgmt_ip_re.findall(out):
                if match not in neighbor_ips:
                    neighbor_ips.append(match)

            if "cdp neighbors" in cmd_lower or "lldp neighbor" in cmd_lower:
                saw_neighbor_cmd = True
                if "device id" in lower or "system name" in lower or neighbor_ips:
                    saw_neighbor_entry = True

            if "err-disabled" in lower and ("err-disable" in lower or "gi" in lower):
                for line in out.splitlines():
                    if "err-disable" in line.lower():
                        findings.append(
                            TriageFinding(
                                severity="CRITICAL",
                                category="err_disabled",
                                summary="Interface in err-disabled state detected",
                                evidence_excerpt=line.strip()[:200],
                            )
                        )
                        break

            if "down" in lower and ("interface" in cmd_lower or "status" in cmd_lower):
                down_lines = [
                    ln.strip()
                    for ln in out.splitlines()
                    if re.search(r"\b(?:notconnect|down/down|administratively down)\b", ln.lower())
                ]
                if down_lines:
                    findings.append(
                        TriageFinding(
                            severity="WARNING",
                            category="link_down",
                            summary=f"Found {len(down_lines)} down/disconnected port(s)",
                            evidence_excerpt=down_lines[0][:200],
                        )
                    )

            if "poe" in cmd_lower or "power inline" in cmd_lower:
                for line in out.splitlines():
                    if any(w in line.lower() for w in ("fault", "deny", "err", "over")):
                        findings.append(
                            TriageFinding(
                                severity="CRITICAL",
                                category="poe_fault",
                                summary="PoE fault or power budget denial detected",
                                evidence_excerpt=line.strip()[:200],
                            )
                        )
                        break

            if "spanning-tree" in cmd_lower and ("blk" in lower or "tcn" in lower):
                findings.append(
                    TriageFinding(
                        severity="WARNING",
                        category="stp_blocking",
                        summary="Spanning Tree blocking port or topology change detected",
                        evidence_excerpt=out.strip().splitlines()[0][:200] if out.strip() else "",
                    )
                )

            if any(marker in lower for marker in ("crc", "input errors")) and re.search(
                r"[1-9]\d*\s+(?:input\s+errors|crc)", lower
            ):
                findings.append(
                    TriageFinding(
                        severity="WARNING",
                        category="interface_errors",
                        summary="Non-zero CRC or input errors observed on interface counters",
                        evidence_excerpt=out.strip().splitlines()[0][:200] if out.strip() else "",
                    )
                )

            if any(tag in out for tag in ("%SYS-", "CRITICAL", "CRIT", "LINK-3-UPDOWN")):
                for line in out.splitlines():
                    if any(tag in line for tag in ("%SYS-", "CRITICAL", "CRIT", "LINK-3-UPDOWN")):
                        findings.append(
                            TriageFinding(
                                severity="WARNING",
                                category="critical_logs",
                                summary="Recent link flap or system critical log entry",
                                evidence_excerpt=line.strip()[:200],
                            )
                        )
                        break

        if saw_neighbor_cmd and not saw_neighbor_entry:
            findings.append(
                TriageFinding(
                    severity="INFO",
                    category="no_neighbors",
                    summary="No CDP/LLDP neighbor entries observed on checked ports",
                    evidence_excerpt="Verify uplink SFP/copper state and protocol enablement.",
                )
            )
        return findings, neighbor_ips

    @staticmethod
    def _format_triage_markdown(
        *,
        target: str,
        vendor: str,
        findings: list[TriageFinding],
        neighbor_ips: list[str],
        guidance: str,
        outputs: list[CommandResult],
    ) -> str:
        lines = [
            f"# Field Triage Report: {target}",
            "",
            f"- Detected Vendor/OS: `{vendor}`",
            f"- Commands Run: `{len(outputs)}`",
            f"- Neighbor IPs: `{', '.join(neighbor_ips) if neighbor_ips else 'none'}`",
            "",
            "## Findings",
        ]
        if not findings:
            lines.append("- No deterministic anomalies flagged in collected outputs.")
        else:
            for item in findings:
                lines.append(
                    f"- **[{item.severity}] {item.category}**: {item.summary} "
                    f"(`{item.evidence_excerpt}`)"
                )
        lines.extend(["", "## Next Step", guidance, "", "## Raw Redacted Outputs"])
        for res in outputs:
            lines.extend([f"### `{res.command}`", "```text", res.output.strip(), "```", ""])
        return "\n".join(lines)

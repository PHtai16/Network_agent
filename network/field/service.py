"""Orchestrates V2 personal field operations over Serial Console, SSH, and SSH Jump."""

from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import logging
import re
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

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
from security.credentials.vault import CredentialVaultService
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
        self._guard = ReadOnlyCommandGuard()
        self._lockout = AntiLockoutAnalyzer()
        self._jump = SshJumpExecutor(redactor=redactor, guard=self._guard)

        self._staged_dir = runtime_dir / "staged_changes"
        self._plans_dir = runtime_dir / "batch_plans"
        self._backups_dir = runtime_dir / "backups" / "field"
        self._triage_dir = runtime_dir / "triage"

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
        enable_safety_timer: bool = False,
        safety_timer_minutes: int = 10,
        run_backup: bool = True,
        save_config: bool = True,
        prefer_serial: bool = False,
    ) -> ApplyStagedResult:
        """Apply a staged configuration only after 1-step hash-bound human confirmation."""
        staged = self._load_staged(change_id)
        if staged.status == "applied":
            raise ApprovalInvalidatedError(
                f"Staged change '{change_id}' was already applied; stage a new change first"
            )
        if not confirmed_by_human:
            raise ApprovalRequiredError(
                f"Staged change '{change_id}' requires explicit confirmed_by_human=True"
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

        dev = self._inventory.get_device(staged.device_name)
        cfg = self._inventory.to_connection_config(dev.name, prefer_serial=prefer_serial)
        enable_secret = (
            self._vault.retrieve_secret(dev.enable_vault_key) if dev.enable_vault_key else None
        )
        transport, secret, en_sec = self._open_transport(cfg, enable_key=dev.enable_vault_key)
        self._redactor.register_secret(secret)
        self._redactor.register_secret(en_sec or enable_secret)

        backup_dto: FieldBackupDTO | None = None
        verify_results: list[CommandResult] = []
        saved = False
        try:
            if run_backup:
                cfg_cmd = _RUNNING_CONFIG_CMD.get(staged.vendor, "show running-config")
                pre_cfg = transport.send_command(cfg_cmd).output
                backup_dto = self._save_backup_text(
                    dev.name,
                    staged.vendor,
                    pre_cfg,
                    kind=f"pre_{staged.change_id[:8]}",
                )

            if enable_safety_timer and staged.vendor in _SAFETY_TIMER_CMD:
                timer_cmds = [
                    tpl.format(minutes=safety_timer_minutes, seconds=safety_timer_minutes * 60)
                    for tpl in _SAFETY_TIMER_CMD[staged.vendor]
                ]
                for tcmd in timer_cmds:
                    if staged.vendor == "cisco":
                        transport.send_command(tcmd)
                    else:
                        transport.send_config_commands([tcmd])

            transport.send_config_commands(staged.commands)

            if save_config and staged.vendor in _SAVE_CONFIG_CMD:
                transport.send_command(_SAVE_CONFIG_CMD[staged.vendor])
                saved = True

            if enable_safety_timer and staged.vendor == "cisco":
                transport.send_command("reload cancel")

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
                    actor="field_operator",
                    action="field.config.applied",
                    resource_type="field_device",
                    resource_id=dev.name,
                    outcome="success",
                    details={
                        "change_id": staged.change_id,
                        "diff_hash": staged.diff_hash,
                        "command_count": len(staged.commands),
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
                    actor="field_operator",
                    action="field.config.failed",
                    resource_type="field_device",
                    resource_id=dev.name,
                    outcome="failure",
                    details={"change_id": staged.change_id, "error": safe_err},
                )
            raise ValidationError(f"Apply failed on '{dev.name}': {safe_err}") from exc
        finally:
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
        dry_run: bool = False,
    ) -> BatchExecutionReport:
        """Execute a staged multi-floor plan in DAG order, blocking dependents on failure."""
        plan_file = self._plans_dir / f"{plan_id}.json"
        if not plan_file.is_file():
            raise NotFoundError(f"Staged batch plan not found: {plan_id}")
        plan = BatchStagedPlan.model_validate_json(plan_file.read_text(encoding="utf-8"))

        if not dry_run:
            if not confirmed_by_human:
                raise ApprovalRequiredError(
                    f"Batch plan '{plan_id}' requires confirmed_by_human=True"
                )
            if not hmac.compare_digest(confirm_plan_hash.strip(), plan.plan_hash):
                raise ApprovalInvalidatedError(
                    f"plan_hash mismatch for batch plan '{plan_id}'"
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
        path = self._staged_dir / f"{change_id}.json"
        if not path.is_file():
            raise NotFoundError(f"Staged change not found: {change_id}")
        return StagedChangeRecord.model_validate_json(path.read_text(encoding="utf-8"))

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

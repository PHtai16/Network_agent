"""Controlled Recovery Manager & Rollback Eligibility Checker preventing blind rollbacks."""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    NotFoundError,
    ValidationError,
)
from database.models.entities import (
    ApprovalModel,
    ConfigurationBackupModel,
    DeploymentModel,
    DeviceModel,
    ProjectModel,
    RecoveryRecordModel,
    WorkflowTaskModel,
)
from database.session import session_scope
from drivers.base.models import DriverOperation, VerificationStatus
from drivers.base.registry import CapabilityRegistry, DriverRegistry
from network.configuration.models import ConfigBackupDTO
from network.configuration.service import ConfigurationEngineService
from network.recovery.models import (
    ControlledRollbackRequest,
    RecoveryActionKind,
    RecoveryRecordDTO,
    RollbackEligibilityRequest,
    RollbackEligibilityResult,
    SnapshotRequest,
)
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor
from transports.base import ConnectionConfig, DeviceTransport
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger(__name__)

TransportFactory = Callable[[ConnectionConfig], DeviceTransport]


class RecoveryManager:
    """Manages snapshots, rollback safety checks, controlled restores, and manual guides."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        config_engine: ConfigurationEngineService,
        driver_registry: DriverRegistry,
        capability_registry: CapabilityRegistry,
        session_manager: ConnectionSessionManager,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._config_engine = config_engine
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._redactor = redactor
        self._audit = audit_service
        self._event_bus = event_bus

    def create_snapshot(self, request: SnapshotRequest) -> ConfigBackupDTO:
        """Persist a redacted configuration snapshot and record recovery history."""
        backup = self._config_engine.store_backup(
            project_id=request.project_id,
            device_id=request.device_id,
            content=request.content,
            backup_kind="snapshot",
        )
        rec_id = str(uuid.uuid4())
        with session_scope(self._session_factory) as db:
            db.add(
                RecoveryRecordModel(
                    id=rec_id,
                    project_id=request.project_id,
                    device_id=request.device_id,
                    deployment_id=request.deployment_id,
                    workflow_id=request.workflow_id,
                    backup_id=backup.id,
                    action_kind=RecoveryActionKind.SNAPSHOT.value,
                    eligible=True,
                    status="COMPLETED",
                    reason=f"Saved sanitized snapshot SHA-256 {backup.sha256[:16]}",
                )
            )
        if self._audit is not None:
            self._audit.record(
                actor="recovery_manager",
                action="recovery.snapshot_created",
                resource_type="configuration_backup",
                resource_id=backup.id,
                outcome="success",
                project_id=request.project_id,
                details={"device_id": request.device_id, "sha256": backup.sha256},
            )
        return backup

    def check_rollback_eligibility(
        self, request: RollbackEligibilityRequest
    ) -> RollbackEligibilityResult:
        """Evaluate vendor, model, firmware, backup integrity, OOB, and lockout risks."""
        blocking: list[str] = []
        warnings: list[str] = []

        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, request.project_id) is None:
                raise NotFoundError(f"Project not found: {request.project_id}")
            device = db.get(DeviceModel, request.device_id)
            if device is None or device.project_id != request.project_id:
                raise NotFoundError(
                    f"Device '{request.device_id}' not found in project '{request.project_id}'"
                )
            if request.deployment_id is not None:
                dep = db.get(DeploymentModel, request.deployment_id)
                if dep is None or dep.project_id != request.project_id:
                    raise NotFoundError(
                        f"Deployment '{request.deployment_id}' not found in project"
                    )

            backup_row: ConfigurationBackupModel | None = None
            if request.backup_id is not None:
                backup_row = db.get(ConfigurationBackupModel, request.backup_id)
                if backup_row is None or backup_row.project_id != request.project_id:
                    backup_row = None
            else:
                backup_row = db.scalar(
                    select(ConfigurationBackupModel)
                    .where(
                        ConfigurationBackupModel.project_id == request.project_id,
                        ConfigurationBackupModel.device_id == request.device_id,
                    )
                    .order_by(ConfigurationBackupModel.created_at.desc())
                )

            unresolved_deps: list[str] = []
            if request.dependent_device_ids:
                active_tasks = db.scalars(
                    select(WorkflowTaskModel).where(
                        WorkflowTaskModel.device_id.in_(request.dependent_device_ids),
                        WorkflowTaskModel.status == "RUNNING",
                    )
                ).all()
                unresolved_deps = [t.device_id for t in active_tasks if t.device_id]

            dev_vendor = device.vendor.strip().lower()
            dev_model = device.model
            dev_os = device.os_version
            dev_hostname = device.hostname

        # 1. Vendor / capability check
        wave1_ok = False
        restore_op_ok = False
        verify_op_ok = False
        try:
            profile = self._capabilities.resolve(dev_vendor, model=dev_model)
            wave1_ok = (
                profile.verification_status != VerificationStatus.NOT_IMPLEMENTED
                and self._drivers.has_driver(dev_vendor)
            )
            restore_op_ok = DriverOperation.RESTORE_CONFIG in profile.supported_operations
            verify_op_ok = DriverOperation.VERIFY_STATE in profile.supported_operations
        except NotFoundError:
            profile = None

        if not wave1_ok:
            blocking.append(
                f"Vendor '{dev_vendor}' does not have an implemented rollback driver"
            )
        if wave1_ok and not restore_op_ok:
            blocking.append(
                f"Driver '{dev_vendor}' capability profile does not support restore_config"
            )
        if wave1_ok and not verify_op_ok:
            warnings.append("Post-rollback verify_state capability is unavailable")

        # 2. Model & firmware known check
        firmware_known = dev_os != "unknown" and dev_model != "unknown"
        if not firmware_known:
            warnings.append(
                f"Device model/firmware partially unknown (model={dev_model}, os={dev_os}); "
                "verify syntax compatibility manually"
            )

        # 3. Backup presence & SHA-256 disk integrity check
        backup_exists = backup_row is not None
        backup_integrity_ok = False
        if backup_row is None:
            blocking.append("No sanitized pre-change configuration backup exists for device")
        else:
            bkp_path = Path(backup_row.storage_path)
            if not bkp_path.is_file():
                blocking.append("Backup file is missing on disk")
            else:
                content = bkp_path.read_text(encoding="utf-8")
                actual_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
                if actual_sha != backup_row.sha256:
                    blocking.append(
                        "Backup SHA-256 checksum mismatch; refuse automated restore "
                        "from tampered file"
                    )
                else:
                    backup_integrity_ok = True

        # 4. Connectivity & OOB lockout prevention
        if not request.management_reachable:
            blocking.append(
                "Device management plane is unreachable; remote automated rollback impossible"
            )
        mgmt_plane_safe = (not request.affects_management_plane) or request.has_out_of_band_access
        if not mgmt_plane_safe:
            blocking.append(
                "Configuration affects management access without verified Out-of-Band (Console) "
                "access; blind rollback blocked to prevent permanent lockout"
            )

        # 5. Save mechanism & dependency safety
        save_ok = request.save_mechanism.strip().lower() in {
            "running-to-startup",
            "atomic-commit",
            "immediate-persist",
            "config-replace",
        }
        if not save_ok:
            blocking.append(f"Unsupported save mechanism '{request.save_mechanism}'")

        deps_clear = len(unresolved_deps) == 0
        if not deps_clear:
            blocking.append(
                f"Dependent downstream devices still running: {unresolved_deps}"
            )

        eligible = len(blocking) == 0
        risk_level = (
            "HIGH"
            if (request.affects_management_plane or not eligible)
            else ("MEDIUM" if warnings or request.dependent_device_ids else "LOW")
        )

        guide: str | None = None
        if not eligible:
            guide = self._build_manual_recovery_guide(
                hostname=dev_hostname,
                vendor=dev_vendor,
                model=dev_model,
                os_version=dev_os,
                backup=backup_row,
                blocking_reasons=blocking,
                warnings=warnings,
                dependent_device_ids=request.dependent_device_ids,
            )
            guide = self._redactor.redact_text(guide)

        checks = {
            "wave1_driver_implemented": wave1_ok,
            "restore_operation_supported": restore_op_ok,
            "firmware_known": firmware_known,
            "backup_exists": backup_exists,
            "backup_integrity_valid": backup_integrity_ok,
            "management_reachable": request.management_reachable,
            "management_plane_safe": mgmt_plane_safe,
            "save_mechanism_supported": save_ok,
            "dependencies_clear": deps_clear,
            "post_rollback_verification_available": verify_op_ok,
        }

        rec_id = str(uuid.uuid4())
        created_at = datetime.now(UTC)
        reason_text = (
            "Rollback eligible under controlled approval gate"
            if eligible
            else "; ".join(blocking)
        )
        with session_scope(self._session_factory) as db:
            db.add(
                RecoveryRecordModel(
                    id=rec_id,
                    project_id=request.project_id,
                    device_id=request.device_id,
                    deployment_id=request.deployment_id,
                    workflow_id=request.workflow_id,
                    backup_id=backup_row.id if backup_row else None,
                    action_kind=(
                        RecoveryActionKind.ELIGIBILITY_CHECK.value
                        if eligible
                        else RecoveryActionKind.MANUAL_RECOVERY_GUIDE.value
                    ),
                    eligible=eligible,
                    status="ELIGIBLE" if eligible else "MANUAL_GUIDE_REQUIRED",
                    reason=self._redactor.redact_text(reason_text),
                    manual_guide_markdown=guide,
                    created_at=created_at,
                )
            )

        if self._audit is not None:
            self._audit.record(
                actor="recovery_manager",
                action="recovery.eligibility_checked",
                resource_type="device",
                resource_id=request.device_id,
                outcome="success" if eligible else "blocked",
                project_id=request.project_id,
                details={
                    "eligible": str(eligible),
                    "risk_level": risk_level,
                    "record_id": rec_id,
                },
            )

        return RollbackEligibilityResult(
            record_id=rec_id,
            project_id=request.project_id,
            device_id=request.device_id,
            backup_id=backup_row.id if backup_row else None,
            eligible=eligible,
            risk_level=risk_level,
            blocking_reasons=blocking,
            warnings=warnings,
            checks=checks,
            manual_recovery_guide=guide,
            created_at=created_at,
        )

    def execute_controlled_rollback(
        self,
        request: ControlledRollbackRequest,
        *,
        transport_factory: TransportFactory | None = None,
    ) -> RecoveryRecordDTO:
        """Execute controlled rollback ONLY if eligible and backed by valid L2/L3 approval."""
        eligibility = self.check_rollback_eligibility(
            RollbackEligibilityRequest(
                project_id=request.project_id,
                device_id=request.device_id,
                deployment_id=request.deployment_id,
                workflow_id=request.workflow_id,
                backup_id=request.backup_id,
                has_out_of_band_access=request.has_out_of_band_access,
                management_reachable=request.management_reachable,
                affects_management_plane=request.affects_management_plane,
                dependent_device_ids=request.dependent_device_ids,
                save_mechanism=request.save_mechanism,
            )
        )
        if not eligibility.eligible or eligibility.backup_id is None:
            raise ValidationError(
                "Automated rollback refused; manual recovery required: "
                + "; ".join(eligibility.blocking_reasons)
            )

        # Verify human approval token strictly before touching device
        with session_scope(self._session_factory) as db:
            approval = db.get(ApprovalModel, request.approval_id)
            if approval is None or approval.project_id != request.project_id:
                raise ApprovalRequiredError(f"Approval '{request.approval_id}' not found")
            if approval.status == "invalidated":
                raise ApprovalInvalidatedError(
                    f"Approval '{request.approval_id}' has been invalidated"
                )
            if approval.status != "approved":
                raise ApprovalRequiredError(
                    f"Approval '{request.approval_id}' status is "
                    f"'{approval.status}', not 'approved'"
                )
            if not approval.device_id or approval.device_id != request.device_id:
                raise ValidationError(
                    f"Approval '{request.approval_id}' belongs to device '{approval.device_id}'"
                )
            if request.affects_management_plane and approval.approval_level != "L3":
                raise ApprovalRequiredError(
                    "Management-plane rollback requires L3 human approval"
                )
            if approval.approval_level not in {"L2", "L3"}:
                raise ApprovalRequiredError(
                    f"Rollback requires L2 or L3 approval, got {approval.approval_level}"
                )

            device = db.get(DeviceModel, request.device_id)
            backup_row = db.get(ConfigurationBackupModel, eligibility.backup_id)
            assert device is not None and backup_row is not None
            vendor = device.vendor.strip().lower()
            model = device.model
            backup_content = Path(backup_row.storage_path).read_text(encoding="utf-8")

        driver = self._drivers.get_driver(
            vendor, session_manager=self._sessions, model=model
        )
        transport = (
            transport_factory(request.connection_config) if transport_factory else None
        )
        session_id: str | None = None
        status = "COMPLETED"
        reason = f"Restored sanitized backup {eligibility.backup_id}"
        dto: RecoveryRecordDTO | None = None
        try:
            sess = driver.connect(
                device_id=request.device_id,
                project_id=request.project_id,
                config=request.connection_config,
                transport=transport,
            )
            session_id = sess.session_id
            driver.restore_config(
                session_id, backup_content, approval_token_id=request.approval_id
            )
            verify_report = driver.verify_state(session_id)
            if not verify_report.passed:
                status = "WARNING"
                reason = (
                    "Backup restored but post-rollback verify_state flagged findings: "
                    + "; ".join(verify_report.findings)
                )
        except Exception as exc:
            status = "FAILED"
            reason = f"Rollback execution failed: {self._redactor.redact_text(str(exc))}"
            raise
        finally:
            if session_id is not None:
                try:
                    driver.disconnect(session_id)
                except Exception as exc:
                    logger.warning(
                        "Failed closing rollback session %s: %s",
                        session_id,
                        self._redactor.redact_text(str(exc)),
                    )
            rec_id = str(uuid.uuid4())
            with session_scope(self._session_factory) as db:
                db.add(
                    RecoveryRecordModel(
                        id=rec_id,
                        project_id=request.project_id,
                        device_id=request.device_id,
                        deployment_id=request.deployment_id,
                        workflow_id=request.workflow_id,
                        backup_id=eligibility.backup_id,
                        action_kind=RecoveryActionKind.CONTROLLED_ROLLBACK.value,
                        eligible=True,
                        status=status,
                        reason=self._redactor.redact_text(reason),
                    )
                )
                db.flush()
                row = db.get(RecoveryRecordModel, rec_id)
                assert row is not None
                dto = self._to_dto(row)

            if self._audit is not None:
                self._audit.record(
                    actor="recovery_manager",
                    action="recovery.rollback_executed",
                    resource_type="device",
                    resource_id=request.device_id,
                    outcome="success" if status != "FAILED" else "failure",
                    project_id=request.project_id,
                    details={"status": status, "backup_id": eligibility.backup_id},
                )
            if self._event_bus is not None:
                self._event_bus.publish(
                    LiveEvent(
                        project_id=request.project_id,
                        workflow_id=request.workflow_id,
                        device_id=request.device_id,
                        event_type="recovery.rollback_executed",
                        severity=(
                            EventSeverity.INFO
                            if status == "COMPLETED"
                            else EventSeverity.WARNING
                        ),
                        payload={"status": status, "backup_id": eligibility.backup_id},
                    )
                )

        assert dto is not None
        return dto

    def list_history(self, project_id: str) -> list[RecoveryRecordDTO]:
        """List chronological recovery evaluations, rollbacks, and manual guides."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(RecoveryRecordModel)
                .where(RecoveryRecordModel.project_id == project_id)
                .order_by(RecoveryRecordModel.created_at.desc())
            ).all()
            return [self._to_dto(r) for r in rows]

    @staticmethod
    def _build_manual_recovery_guide(
        *,
        hostname: str,
        vendor: str,
        model: str,
        os_version: str,
        backup: ConfigurationBackupModel | None,
        blocking_reasons: list[str],
        warnings: list[str],
        dependent_device_ids: list[str],
    ) -> str:
        backup_ref = (
            f"{backup.storage_path} (SHA-256: `{backup.sha256}`)"
            if backup is not None
            else "No verified local backup recorded"
        )
        if vendor == "cisco":
            vendor_steps = (
                "1. Connect via Out-of-Band Console (9600 8N1) to avoid SSH lockout.\n"
                "2. Inspect current state: `show ip interface brief` & `show vlan brief`.\n"
                "3. Restore sanitized pre-change config selectively or run "
                "`configure replace`.\n"
                "4. Persist only after connectivity check: "
                "`copy running-config startup-config`."
            )
        elif vendor == "mikrotik":
            vendor_steps = (
                "1. Connect via local Console or Winbox MAC-Telnet (Out-of-Band).\n"
                "2. Enable Safe Mode (`Ctrl+X`) before applying manual revert commands.\n"
                "3. Re-apply verified export sections from pre-change backup.\n"
                "4. Verify `/interface/print` and `/ip/route/print` before exiting Safe Mode."
            )
        elif vendor == "fortinet":
            vendor_steps = (
                "1. Connect via Console port or dedicated management interface.\n"
                "2. Check `get system status` and `diagnose sys ha status`.\n"
                "3. Review pre-change sanitized backup and restore `config system`/"
                "`config firewall` blocks.\n"
                "4. Verify session connectivity before committing."
            )
        else:
            vendor_steps = (
                "1. Connect directly via Out-of-Band Console port.\n"
                "2. Verify device model/firmware before executing manual restore commands.\n"
                "3. Apply only verified sections from pre-change backup and test reachability."
            )

        lines = [
            f"# Manual Recovery Guide: {hostname}",
            "",
            f"- **Vendor / Model / OS**: `{vendor}` / `{model}` / `{os_version}`",
            f"- **Pre-change Backup Reference**: {backup_ref}",
            "",
            "## Why Automated Rollback Was Blocked",
            *[f"- {reason}" for reason in blocking_reasons],
        ]
        if warnings:
            lines.extend(["", "## Warnings", *[f"- {w}" for w in warnings]])
        if dependent_device_ids:
            lines.extend(
                [
                    "",
                    "## Downstream Dependent Devices",
                    f"- Verify/stabilize dependent devices after restoring `{hostname}`: "
                    + ", ".join(dependent_device_ids),
                ]
            )
        lines.extend(["", "## Operator Step-by-Step Procedure", vendor_steps])
        return "\n".join(lines)

    @staticmethod
    def _to_dto(row: RecoveryRecordModel) -> RecoveryRecordDTO:
        return RecoveryRecordDTO(
            id=row.id,
            project_id=row.project_id,
            device_id=row.device_id,
            deployment_id=row.deployment_id,
            workflow_id=row.workflow_id,
            backup_id=row.backup_id,
            action_kind=row.action_kind,
            eligible=row.eligible,
            status=row.status,
            reason=row.reason,
            manual_guide_markdown=row.manual_guide_markdown,
            created_at=row.created_at,
        )

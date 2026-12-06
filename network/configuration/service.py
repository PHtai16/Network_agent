"""Configuration Engine Service orchestrating preflight, rendering, diffing, and backup."""

from __future__ import annotations

import difflib
import hashlib
import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError, ValidationError
from database.models.entities import (
    ApprovalModel,
    ConfigurationBackupModel,
    ConfigurationModel,
    ConfigurationVersionModel,
    DeviceModel,
    ProjectModel,
)
from database.session import session_scope
from drivers.base.models import DriverOperation, VerificationStatus
from drivers.base.registry import CapabilityRegistry, DriverRegistry
from network.configuration.models import (
    ConfigBackupDTO,
    ConfigRiskLevel,
    PreflightResult,
    RenderedConfigDTO,
)
from network.configuration.templates import render_vendor_configuration
from network.planning.models import NetworkBlueprint
from network.reconciliation.engine import ReconciliationEngine
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor
from transports.session_manager.manager import ConnectionSessionManager

if TYPE_CHECKING:
    from ai.knowledge.service import KnowledgeService
    from ai.knowledge.vendor_docs import VendorDocLoader

logger = logging.getLogger(__name__)


class ConfigurationEngineService:
    """Renders vendor configs from reconciled Blueprints, versions diffs, and manages backups."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        backups_dir: Path,
        driver_registry: DriverRegistry,
        capability_registry: CapabilityRegistry,
        session_manager: ConnectionSessionManager,
        reconciliation_engine: ReconciliationEngine,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        knowledge_service: KnowledgeService | None = None,
        vendor_docs: VendorDocLoader | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._backups_dir = backups_dir
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._reconciliation = reconciliation_engine
        self._redactor = redactor
        self._audit = audit_service
        self._knowledge = knowledge_service
        self._vendor_docs = vendor_docs

    def preflight_check(
        self,
        *,
        project_id: str,
        device_id: str,
        blueprint: NetworkBlueprint,
        allow_unreconciled: bool = False,
    ) -> PreflightResult:
        """Verify device identity, driver capability, blueprint clarity, and reconciliation."""
        blockers: list[str] = []
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            device = db.get(DeviceModel, device_id)
            if device is None or device.project_id != project_id:
                raise NotFoundError(f"Device '{device_id}' not found in project '{project_id}'")
            vendor = device.vendor.strip().lower()

        if vendor in {"", "unknown"}:
            blockers.append("Device vendor is unknown; identify device before generating config.")
        elif not self._drivers.has_driver(vendor):
            blockers.append(
                f"Vendor '{vendor}' has no implemented Wave 1 driver "
                f"(status={VerificationStatus.NOT_IMPLEMENTED.value})."
            )
        else:
            profile = self._capabilities.resolve(vendor)
            if (
                DriverOperation.APPLY_CONFIG in profile.unsupported_operations
                or DriverOperation.APPLY_CONFIG not in profile.supported_operations
            ):
                blockers.append(f"Capability profile for '{vendor}' disables APPLY_CONFIG.")

        if blueprint.conflicts:
            blockers.append(
                f"NetworkBlueprint contains {len(blueprint.conflicts)} unresolved IPAM conflict(s)."
            )

        if not allow_unreconciled:
            drift_report = self._reconciliation.list_drifts(project_id)
            if not drift_report.ready_for_configuration:
                blockers.append(
                    f"Reconciliation has {drift_report.open_drift_count} open and "
                    f"{drift_report.blocked_count} blocked drift(s)."
                )

        return PreflightResult(
            passed=not blockers,
            device_id=device_id,
            vendor=vendor,
            blockers=blockers,
        )

    def render_and_version(
        self,
        *,
        project_id: str,
        device_id: str,
        blueprint: NetworkBlueprint,
        current_config: str = "",
        allow_unreconciled: bool = False,
    ) -> RenderedConfigDTO:
        """Run preflight, render vendor config, validate syntax, diff, version & invalidate."""
        preflight = self.preflight_check(
            project_id=project_id,
            device_id=device_id,
            blueprint=blueprint,
            allow_unreconciled=allow_unreconciled,
        )
        if not preflight.passed:
            raise ValidationError(
                "Configuration preflight failed: " + "; ".join(preflight.blockers)
            )

        with session_scope(self._session_factory) as db:
            device = db.get(DeviceModel, device_id)
            assert device is not None
            hostname = device.hostname
            vendor = device.vendor.strip().lower()
            model = device.model
            os_version = device.os_version

        device_plan = next(
            (d for d in blueprint.devices if d.hostname.lower() == hostname.lower()),
            None,
        )
        lines = render_vendor_configuration(
            vendor=vendor,
            hostname=hostname,
            blueprint=blueprint,
            device_plan=device_plan,
        )

        # Validate syntax via Driver contract (Driver never generates Blueprint config itself)
        driver = self._drivers.get_driver(vendor, session_manager=self._sessions)
        syntax_res = driver.validate_vendor_syntax(lines)
        if not syntax_res.valid:
            raise ValidationError(
                f"Vendor syntax validation failed for {vendor}: " + "; ".join(syntax_res.errors)
            )

        rendered_text = self._redactor.redact_text("\n".join(lines) + "\n")
        sanitized_current = self._redactor.redact_text(current_config)
        diff_lines = list(
            difflib.unified_diff(
                sanitized_current.splitlines(keepends=True),
                rendered_text.splitlines(keepends=True),
                fromfile=f"{hostname}:running",
                tofile=f"{hostname}:proposed",
            )
        )
        diff_text = "".join(diff_lines)
        diff_hash = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()

        is_high_risk = bool(
            blueprint.wan_pppoe or blueprint.routes or blueprint.policies or blueprint.nat_rules
        )
        risk_level = ConfigRiskLevel.HIGH if is_high_risk else ConfigRiskLevel.MEDIUM
        hints: list[str] = []
        if self._knowledge is not None:
            verified = self._knowledge.retrieve_verified(
                skill_id="network-deployment",
                vendor=vendor,
                model=model,
                firmware=os_version,
                limit=5,
            )
            hints = [
                f"[{item.vendor}/{item.model}@{item.firmware}] {item.content}"
                for item in verified
            ]
        doc_refs: list[str] = []
        if self._vendor_docs is not None:
            doc_categories = ["commit_rollback"]
            if blueprint.vlans:
                doc_categories.extend(["vlan_l2", "svi_l3"])
            if any(entry.dhcp_pool is not None for entry in blueprint.ip_plans):
                doc_categories.append("dhcp")
            if blueprint.wan_pppoe is not None:
                doc_categories.append("wan_pppoe")
            if blueprint.nat_rules or blueprint.policies:
                doc_categories.append("nat_firewall")
            if blueprint.routes:
                doc_categories.append("routing")
            doc_refs = self._vendor_docs.build_config_references(
                vendor,
                categories=doc_categories,
                limit=6,
            )

        with session_scope(self._session_factory) as db:
            cfg_row = db.scalar(
                select(ConfigurationModel).where(
                    ConfigurationModel.project_id == project_id,
                    ConfigurationModel.device_id == device_id,
                )
            )
            if cfg_row is None:
                cfg_row = ConfigurationModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    device_id=device_id,
                    vendor=vendor,
                )
                db.add(cfg_row)
                db.flush()

            existing_versions = db.scalars(
                select(ConfigurationVersionModel).where(
                    ConfigurationVersionModel.configuration_id == cfg_row.id
                )
            ).all()
            next_num = max((v.version_number for v in existing_versions), default=0) + 1

            ver_row = ConfigurationVersionModel(
                id=str(uuid.uuid4()),
                configuration_id=cfg_row.id,
                version_number=next_num,
                rendered_config=rendered_text,
                diff_text=diff_text,
                diff_hash=diff_hash,
                preflight_passed=True,
            )
            db.add(ver_row)
            db.flush()
            cfg_row.active_version_id = ver_row.id

            # Invalidate prior pending or approved tokens on this device if diff changed
            prior_approvals = db.scalars(
                select(ApprovalModel).where(
                    ApprovalModel.project_id == project_id,
                    ApprovalModel.device_id == device_id,
                    ApprovalModel.status.in_(("pending", "approved")),
                )
            ).all()
            for app_row in prior_approvals:
                if app_row.diff_hash != diff_hash:
                    app_row.status = "invalidated"
                    app_row.invalidated_at = datetime.now(UTC)

            dto = RenderedConfigDTO(
                configuration_id=cfg_row.id,
                version_id=ver_row.id,
                project_id=project_id,
                device_id=device_id,
                vendor=vendor,
                version_number=next_num,
                rendered_config=rendered_text,
                diff_text=diff_text,
                diff_hash=diff_hash,
                preflight_passed=True,
                syntax_valid=syntax_res.valid,
                syntax_errors=syntax_res.errors,
                risk_level=risk_level,
                approval_tier_required=risk_level.value,
                knowledge_hints=hints,
                vendor_doc_references=doc_refs,
                created_at=ver_row.created_at,
            )

        if self._audit is not None:
            self._audit.record(
                actor="configuration_engine",
                action="configuration.rendered",
                resource_type="device",
                resource_id=device_id,
                outcome="success",
                project_id=project_id,
                details={
                    "version_number": str(dto.version_number),
                    "risk_level": dto.risk_level.value,
                },
            )
        return dto

    def store_backup(
        self,
        *,
        project_id: str,
        device_id: str,
        content: str,
        backup_kind: str = "pre_change",
    ) -> ConfigBackupDTO:
        """Persist redacted device configuration backup on disk and SQLite."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            device = db.get(DeviceModel, device_id)
            if device is None or device.project_id != project_id:
                raise NotFoundError(f"Device '{device_id}' not found in project '{project_id}'")

        redacted_content = self._redactor.redact_text(content)
        digest = hashlib.sha256(redacted_content.encode("utf-8")).hexdigest()
        target_dir = self._backups_dir / project_id
        target_dir.mkdir(parents=True, exist_ok=True)
        backup_id = str(uuid.uuid4())
        backup_file = target_dir / f"{device_id}_{backup_kind}_{digest[:10]}.cfg"
        backup_file.write_text(redacted_content, encoding="utf-8")

        with session_scope(self._session_factory) as db:
            row = ConfigurationBackupModel(
                id=backup_id,
                project_id=project_id,
                device_id=device_id,
                backup_kind=backup_kind,
                storage_path=str(backup_file),
                sha256=digest,
            )
            db.add(row)
            db.flush()
            return ConfigBackupDTO(
                id=row.id,
                project_id=row.project_id,
                device_id=row.device_id,
                backup_kind=row.backup_kind,
                storage_path=row.storage_path,
                sha256=row.sha256,
                created_at=row.created_at,
            )

    def list_configurations(self, project_id: str) -> list[RenderedConfigDTO]:
        """List rendered configuration versions for all devices in ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            configs = db.scalars(
                select(ConfigurationModel).where(ConfigurationModel.project_id == project_id)
            ).all()
            results: list[RenderedConfigDTO] = []
            for cfg in configs:
                versions = db.scalars(
                    select(ConfigurationVersionModel)
                    .where(ConfigurationVersionModel.configuration_id == cfg.id)
                    .order_by(ConfigurationVersionModel.version_number.desc())
                ).all()
                for ver in versions:
                    results.append(
                        RenderedConfigDTO(
                            configuration_id=cfg.id,
                            version_id=ver.id,
                            project_id=cfg.project_id,
                            device_id=cfg.device_id,
                            vendor=cfg.vendor,
                            version_number=ver.version_number,
                            rendered_config=ver.rendered_config,
                            diff_text=ver.diff_text,
                            diff_hash=ver.diff_hash,
                            preflight_passed=ver.preflight_passed,
                            syntax_valid=True,
                            syntax_errors=[],
                            risk_level=ConfigRiskLevel.MEDIUM,
                            approval_tier_required=ConfigRiskLevel.MEDIUM.value,
                            created_at=ver.created_at,
                        )
                    )
            return results

    def list_backups(self, project_id: str) -> list[ConfigBackupDTO]:
        """List stored configuration backups for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(ConfigurationBackupModel)
                .where(ConfigurationBackupModel.project_id == project_id)
                .order_by(ConfigurationBackupModel.created_at.desc())
            ).all()
            return [
                ConfigBackupDTO(
                    id=r.id,
                    project_id=r.project_id,
                    device_id=r.device_id,
                    backup_kind=r.backup_kind,
                    storage_path=r.storage_path,
                    sha256=r.sha256,
                    created_at=r.created_at,
                )
                for r in rows
            ]

    def stage_dynamic_config(
        self,
        *,
        project_id: str,
        device_id: str,
        candidate_lines: list[str],
        current_config: str = "",
    ) -> RenderedConfigDTO:
        """Validate, diff, and version arbitrary AI/operator CLI lines cleanly."""
        if not candidate_lines or not any(line.strip() for line in candidate_lines):
            raise ValidationError("stage_dynamic_config requires non-empty candidate_lines")
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            device = db.get(DeviceModel, device_id)
            if device is None or device.project_id != project_id:
                raise NotFoundError(f"Device '{device_id}' not found in project '{project_id}'")
            hostname = device.hostname
            vendor = device.vendor.strip().lower()

        if not self._drivers.has_driver(vendor):
            raise ValidationError(
                f"Vendor '{vendor}' has no implemented Wave 1 driver "
                f"(status={VerificationStatus.NOT_IMPLEMENTED.value})."
            )
        driver = self._drivers.get_driver(vendor, session_manager=self._sessions)
        syntax_res = driver.validate_vendor_syntax(candidate_lines)
        if not syntax_res.valid:
            raise ValidationError(
                f"Vendor syntax validation failed for {vendor}: " + "; ".join(syntax_res.errors)
            )

        rendered_text = self._redactor.redact_text(
            "\n".join(ln.rstrip() for ln in candidate_lines if ln.strip()) + "\n"
        )
        sanitized_current = self._redactor.redact_text(current_config)
        diff_lines = list(
            difflib.unified_diff(
                sanitized_current.splitlines(keepends=True),
                rendered_text.splitlines(keepends=True),
                fromfile=f"{hostname}:running",
                tofile=f"{hostname}:dynamic_candidate",
            )
        )
        diff_text = "".join(diff_lines)
        diff_hash = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()

        from network.configuration.anti_lockout import AntiLockoutAnalyzer

        lockout = AntiLockoutAnalyzer().analyze(candidate_lines, vendor=vendor)
        risk_level = (
            ConfigRiskLevel.HIGH
            if lockout.risk_level in {"HIGH", "CRITICAL"}
            else ConfigRiskLevel.MEDIUM
        )

        with session_scope(self._session_factory) as db:
            cfg_row = db.scalar(
                select(ConfigurationModel).where(
                    ConfigurationModel.project_id == project_id,
                    ConfigurationModel.device_id == device_id,
                )
            )
            if cfg_row is None:
                cfg_row = ConfigurationModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    device_id=device_id,
                    vendor=vendor,
                )
                db.add(cfg_row)
                db.flush()

            existing_versions = db.scalars(
                select(ConfigurationVersionModel).where(
                    ConfigurationVersionModel.configuration_id == cfg_row.id
                )
            ).all()
            next_num = max((v.version_number for v in existing_versions), default=0) + 1
            ver_row = ConfigurationVersionModel(
                id=str(uuid.uuid4()),
                configuration_id=cfg_row.id,
                version_number=next_num,
                rendered_config=rendered_text,
                diff_text=diff_text,
                diff_hash=diff_hash,
                preflight_passed=True,
            )
            db.add(ver_row)
            db.flush()
            cfg_row.active_version_id = ver_row.id

            prior_approvals = db.scalars(
                select(ApprovalModel).where(
                    ApprovalModel.project_id == project_id,
                    ApprovalModel.device_id == device_id,
                    ApprovalModel.status.in_(("pending", "approved")),
                )
            ).all()
            for app_row in prior_approvals:
                if app_row.diff_hash != diff_hash:
                    app_row.status = "invalidated"
                    app_row.invalidated_at = datetime.now(UTC)

            return RenderedConfigDTO(
                configuration_id=cfg_row.id,
                version_id=ver_row.id,
                project_id=project_id,
                device_id=device_id,
                vendor=vendor,
                version_number=next_num,
                rendered_config=rendered_text,
                diff_text=diff_text,
                diff_hash=diff_hash,
                preflight_passed=True,
                syntax_valid=syntax_res.valid,
                syntax_errors=syntax_res.errors,
                risk_level=risk_level,
                approval_tier_required=risk_level.value,
                created_at=ver_row.created_at,
            )

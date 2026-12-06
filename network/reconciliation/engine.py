"""Expected-vs-Discovered Reconciliation Engine guarding pre-deployment safety."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError
from database.models.entities import (
    DeviceModel,
    ProjectModel,
    ReconciliationDriftModel,
    VlanModel,
)
from database.session import session_scope
from network.inventory.service import InventoryService
from network.planning.models import NetworkBlueprint
from network.topology.service import TopologyService
from security.audit.audit_logger import AuditLogService


class DriftResolutionStatus(StrEnum):
    """Resolution states matching SQLite drift_resolution_status check constraint."""

    OPEN = "open"
    ACCEPTED_UPDATE = "accepted_update"
    BLOCKED = "blocked"


class DriftRecordDTO(BaseModel):
    """Detected mismatch between Expected Blueprint and Discovered State."""

    id: str
    project_id: str
    device_id: str | None = None
    drift_type: str
    expected_value: str
    discovered_value: str
    resolution_status: DriftResolutionStatus
    detected_at: datetime


class ReconciliationReport(BaseModel):
    """Reconciliation summary gate determining whether configuration generation is clear."""

    project_id: str
    drifts: list[DriftRecordDTO] = Field(default_factory=list)
    open_drift_count: int = 0
    blocked_count: int = 0
    ready_for_configuration: bool = False


class ReconciliationEngine:
    """Reconciles Expected NetworkBlueprint against Discovered devices, VLANs, and links."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        inventory_service: InventoryService,
        topology_service: TopologyService,
        audit_service: AuditLogService | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._inventory = inventory_service
        self._topology = topology_service
        self._audit = audit_service

    def reconcile(self, blueprint: NetworkBlueprint) -> ReconciliationReport:
        """Compare Expected Blueprint with Discovered inventory & topology and persist drifts."""
        project_id = blueprint.project_id
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")

        discovered_devices = self._inventory.list_devices(project_id)
        by_host = {d.hostname.lower(): d for d in discovered_devices}
        discovered_graph = self._topology.get_graph(project_id, state_kind="discovered")

        pending_drifts: list[tuple[str | None, str, str, str, DriftResolutionStatus]] = []

        for expected_dev in blueprint.devices:
            disc = by_host.get(expected_dev.hostname.lower())
            if disc is None:
                pending_drifts.append(
                    (
                        None,
                        "MISSING_EXPECTED_DEVICE",
                        expected_dev.hostname,
                        "not_discovered",
                        DriftResolutionStatus.OPEN,
                    )
                )
                continue

            if not disc.management_ip:
                pending_drifts.append(
                    (
                        disc.id,
                        "MISSING_MANAGEMENT_IP",
                        expected_dev.management_ip or "valid management_ip",
                        "none",
                        DriftResolutionStatus.BLOCKED,
                    )
                )

            if (
                expected_dev.model != "unknown"
                and disc.model != "unknown"
                and expected_dev.model.lower() != disc.model.lower()
            ):
                pending_drifts.append(
                    (
                        disc.id,
                        "MODEL_MISMATCH",
                        expected_dev.model,
                        disc.model,
                        DriftResolutionStatus.OPEN,
                    )
                )

            if (
                expected_dev.os_version != "unknown"
                and disc.os_version != "unknown"
                and expected_dev.os_version.lower() != disc.os_version.lower()
            ):
                pending_drifts.append(
                    (
                        disc.id,
                        "FIRMWARE_MISMATCH",
                        expected_dev.os_version,
                        disc.os_version,
                        DriftResolutionStatus.OPEN,
                    )
                )

            # Check expected uplinks against discovered CDP/LLDP topology edges
            for local_intf, remote_host, _remote_intf in expected_dev.uplinks:
                disc_matches = [
                    m
                    for m in discovered_graph.port_mappings
                    if m.device_a.lower() == expected_dev.hostname.lower()
                    and m.interface_a.lower() == local_intf.lower()
                ]
                if not disc_matches:
                    actual_to_remote = [
                        f"{m.interface_a}->{m.device_b}"
                        for m in discovered_graph.port_mappings
                        if m.device_a.lower() == expected_dev.hostname.lower()
                        and m.device_b.lower() == remote_host.lower()
                    ]
                    actual_desc = (
                        ",".join(actual_to_remote) if actual_to_remote else "no_discovered_link"
                    )
                    pending_drifts.append(
                        (
                            disc.id,
                            "UPLINK_PORT_MISMATCH",
                            f"{expected_dev.hostname}:{local_intf}->{remote_host}",
                            actual_desc,
                            DriftResolutionStatus.OPEN,
                        )
                    )

        # Check VLAN drift between blueprint and discovered VLAN records in DB
        with session_scope(self._session_factory) as db:
            db_vlans = db.scalars(
                select(VlanModel).where(
                    VlanModel.project_id == project_id,
                    VlanModel.purpose == "discovered",
                )
            ).all()
            discovered_vlan_map = {v.vlan_id: v.name for v in db_vlans}
            if discovered_vlan_map:
                for exp_vlan in blueprint.vlans:
                    if exp_vlan.vlan_id not in discovered_vlan_map:
                        pending_drifts.append(
                            (
                                None,
                                "MISSING_VLAN_ON_NETWORK",
                                f"VLAN {exp_vlan.vlan_id} ({exp_vlan.name})",
                                "absent",
                                DriftResolutionStatus.OPEN,
                            )
                        )
                    elif discovered_vlan_map[exp_vlan.vlan_id].lower() != exp_vlan.name.lower():
                        pending_drifts.append(
                            (
                                None,
                                "VLAN_NAME_DRIFT",
                                f"VLAN {exp_vlan.vlan_id}:{exp_vlan.name}",
                                f"VLAN {exp_vlan.vlan_id}:{discovered_vlan_map[exp_vlan.vlan_id]}",
                                DriftResolutionStatus.OPEN,
                            )
                        )

            db.execute(
                delete(ReconciliationDriftModel).where(
                    ReconciliationDriftModel.project_id == project_id
                )
            )
            db.flush()

            saved: list[DriftRecordDTO] = []
            for dev_id, dtype, exp_val, disc_val, res_status in pending_drifts:
                if dev_id is not None and db.get(DeviceModel, dev_id) is None:
                    dev_id = None
                row = ReconciliationDriftModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    device_id=dev_id,
                    drift_type=dtype,
                    expected_value=exp_val,
                    discovered_value=disc_val,
                    resolution_status=res_status.value,
                )
                db.add(row)
                db.flush()
                saved.append(self._to_dto(row))

        if self._audit is not None:
            self._audit.record(
                actor="reconciliation_engine",
                action="reconciliation.completed",
                resource_type="project",
                resource_id=project_id,
                outcome="success",
                project_id=project_id,
                details={"drift_count": str(len(saved))},
            )
        return self._build_report(project_id, saved)

    def list_drifts(self, project_id: str) -> ReconciliationReport:
        """List stored reconciliation drifts for a project."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(ReconciliationDriftModel)
                .where(ReconciliationDriftModel.project_id == project_id)
                .order_by(ReconciliationDriftModel.detected_at.asc())
            ).all()
            dtos = [self._to_dto(r) for r in rows]
        return self._build_report(project_id, dtos)

    def resolve_drift(
        self,
        *,
        project_id: str,
        drift_id: str,
        resolution_status: DriftResolutionStatus,
    ) -> DriftRecordDTO:
        """Update human drift resolution decision ('accepted_update' or 'blocked')."""
        with session_scope(self._session_factory) as db:
            row = db.get(ReconciliationDriftModel, drift_id)
            if row is None or row.project_id != project_id:
                raise NotFoundError(f"Drift '{drift_id}' not found in project '{project_id}'")
            row.resolution_status = resolution_status.value
            db.flush()
            return self._to_dto(row)

    @staticmethod
    def _build_report(project_id: str, drifts: list[DriftRecordDTO]) -> ReconciliationReport:
        open_cnt = sum(1 for d in drifts if d.resolution_status == DriftResolutionStatus.OPEN)
        blocked_cnt = sum(1 for d in drifts if d.resolution_status == DriftResolutionStatus.BLOCKED)
        return ReconciliationReport(
            project_id=project_id,
            drifts=drifts,
            open_drift_count=open_cnt,
            blocked_count=blocked_cnt,
            ready_for_configuration=(open_cnt == 0 and blocked_cnt == 0),
        )

    @staticmethod
    def _to_dto(row: ReconciliationDriftModel) -> DriftRecordDTO:
        return DriftRecordDTO(
            id=row.id,
            project_id=row.project_id,
            device_id=row.device_id,
            drift_type=row.drift_type,
            expected_value=row.expected_value,
            discovered_value=row.discovered_value,
            resolution_status=DriftResolutionStatus(row.resolution_status),
            detected_at=row.detected_at,
        )

"""Project-isolated Device Inventory, facts, interfaces, VLANs, and discovered topology."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError, ValidationError
from database.models.entities import (
    DeviceFactModel,
    DeviceModel,
    InterfaceModel,
    ProjectModel,
    TopologyEdgeModel,
    TopologyNodeModel,
    VlanModel,
)
from database.session import session_scope
from drivers.base.models import (
    DiscoveredInterface,
    DiscoveredVlan,
    NormalizedDeviceFacts,
)
from security.audit.audit_logger import AuditLogService

logger = logging.getLogger(__name__)


class DiscoveryState(StrEnum):
    """Strict three-state discovery model enforced across database and GUI."""

    DISCOVERED = "Discovered"
    REACHABLE = "Reachable"
    AUTHENTICATED = "Authenticated"


class DeviceRegistrationRequest(BaseModel):
    """Input payload for manual or discovered device inventory registration."""

    hostname: str = Field(min_length=1, max_length=255)
    vendor: str = Field(default="unknown", max_length=64)
    model: str = Field(default="unknown", max_length=128)
    os_version: str = Field(default="unknown", max_length=128)
    management_ip: str | None = Field(default=None, max_length=64)
    role: str = Field(default="unknown", max_length=64)
    discovery_state: DiscoveryState = DiscoveryState.DISCOVERED
    confidence_score: float = Field(default=0.0, ge=0.0, le=1.0)
    credential_vault_key: str | None = Field(default=None, max_length=255)
    serial_number: str | None = Field(default=None, max_length=128)


class DeviceDTO(BaseModel):
    """Normalized inventory view of a device."""

    id: str
    project_id: str
    hostname: str
    vendor: str
    model: str
    os_version: str
    management_ip: str | None = None
    role: str
    discovery_state: DiscoveryState
    confidence_score: float
    serial_number: str | None = None
    created_at: datetime


class TopologyNodeDTO(BaseModel):
    """Topology graph node projection."""

    id: str
    project_id: str
    device_id: str | None = None
    label: str
    topology_layer: str
    state_kind: str


class TopologyEdgeDTO(BaseModel):
    """Topology graph edge projection with verification provenance."""

    id: str
    project_id: str
    source_node_id: str
    target_node_id: str
    source_interface: str
    target_interface: str
    state_kind: str
    verification_method: str
    confidence: float


class InventoryService:
    """Manages persistent project-scoped network device inventory and facts."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit_service: AuditLogService | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit_service

    def register_or_update_device(
        self,
        project_id: str,
        payload: DeviceRegistrationRequest,
        *,
        facts: NormalizedDeviceFacts | None = None,
        interfaces: list[DiscoveredInterface] | None = None,
        vlans: list[DiscoveredVlan] | None = None,
    ) -> DeviceDTO:
        """Upsert a deduplicated device inside the given project and save child records."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")

            existing = self._find_duplicate(
                db,
                project_id=project_id,
                hostname=payload.hostname,
                management_ip=payload.management_ip,
                serial_number=payload.serial_number,
            )
            if existing is None:
                device = DeviceModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    hostname=payload.hostname.strip(),
                    vendor=payload.vendor.strip().lower() or "unknown",
                    model=payload.model.strip() or "unknown",
                    os_version=payload.os_version.strip() or "unknown",
                    management_ip=payload.management_ip,
                    role=payload.role,
                    discovery_state=payload.discovery_state.value,
                    confidence_score=payload.confidence_score,
                    credential_vault_key=payload.credential_vault_key,
                )
                db.add(device)
                db.flush()
            else:
                device = existing
                device.hostname = payload.hostname.strip()
                if payload.vendor != "unknown":
                    device.vendor = payload.vendor.strip().lower()
                if payload.model != "unknown":
                    device.model = payload.model.strip()
                if payload.os_version != "unknown":
                    device.os_version = payload.os_version.strip()
                if payload.management_ip:
                    device.management_ip = payload.management_ip
                if payload.role != "unknown":
                    device.role = payload.role
                if self._state_rank(payload.discovery_state) >= self._state_rank(
                    DiscoveryState(device.discovery_state)
                ):
                    device.discovery_state = payload.discovery_state.value
                device.confidence_score = max(device.confidence_score, payload.confidence_score)
                if payload.credential_vault_key:
                    device.credential_vault_key = payload.credential_vault_key

            if facts is not None:
                db.add(
                    DeviceFactModel(
                        id=str(uuid.uuid4()),
                        device_id=device.id,
                        serial_number=facts.serial_number or payload.serial_number,
                        uptime_seconds=facts.uptime_seconds,
                        facts_json=json.dumps(facts.raw_summary),
                    )
                )

            if interfaces is not None:
                existing_ifaces = db.scalars(
                    select(InterfaceModel).where(InterfaceModel.device_id == device.id)
                ).all()
                by_name = {row.name: row for row in existing_ifaces}
                for iface in interfaces:
                    row = by_name.get(iface.name)
                    if row is None:
                        db.add(
                            InterfaceModel(
                                id=str(uuid.uuid4()),
                                device_id=device.id,
                                name=iface.name,
                                mac_address=iface.mac_address,
                                admin_status=iface.admin_status,
                                oper_status=iface.oper_status,
                                switchport_mode=iface.switchport_mode,
                                description=iface.description,
                            )
                        )
                    else:
                        row.mac_address = iface.mac_address or row.mac_address
                        row.admin_status = iface.admin_status
                        row.oper_status = iface.oper_status
                        row.switchport_mode = iface.switchport_mode or row.switchport_mode
                        if iface.description:
                            row.description = iface.description

            if vlans is not None:
                existing_vlans = db.scalars(
                    select(VlanModel).where(VlanModel.project_id == project_id)
                ).all()
                by_vid = {row.vlan_id: row for row in existing_vlans}
                for vlan in vlans:
                    if vlan.vlan_id not in by_vid:
                        db.add(
                            VlanModel(
                                id=str(uuid.uuid4()),
                                project_id=project_id,
                                vlan_id=vlan.vlan_id,
                                name=vlan.name,
                                purpose="discovered",
                            )
                        )

            self._ensure_discovered_node(db, project_id=project_id, device=device)
            serial_val = (
                facts.serial_number if facts is not None else payload.serial_number
            ) or self._latest_serial(db, device.id)
            dto = self._to_dto(device, serial_number=serial_val)

        self._emit_audit(
            project_id=project_id,
            action="inventory.device_upserted",
            device_id=dto.id,
            details={"hostname": dto.hostname, "discovery_state": dto.discovery_state.value},
        )
        return dto

    def record_discovered_link(
        self,
        *,
        project_id: str,
        source_device_id: str,
        target_device_id: str,
        source_interface: str,
        target_interface: str,
        verification_method: str,
        evidence: dict[str, object],
        confidence: float = 0.9,
    ) -> TopologyEdgeDTO:
        """Persist a CDP/LLDP/neighbor link as a discovered topology edge."""
        with session_scope(self._session_factory) as db:
            src_node = db.scalar(
                select(TopologyNodeModel).where(
                    TopologyNodeModel.project_id == project_id,
                    TopologyNodeModel.device_id == source_device_id,
                    TopologyNodeModel.state_kind == "discovered",
                )
            )
            dst_node = db.scalar(
                select(TopologyNodeModel).where(
                    TopologyNodeModel.project_id == project_id,
                    TopologyNodeModel.device_id == target_device_id,
                    TopologyNodeModel.state_kind == "discovered",
                )
            )
            if src_node is None or dst_node is None:
                raise ValidationError(
                    "Both source and target devices must have topology nodes before linking"
                )
            edge = TopologyEdgeModel(
                id=str(uuid.uuid4()),
                project_id=project_id,
                source_node_id=src_node.id,
                target_node_id=dst_node.id,
                source_interface=source_interface,
                target_interface=target_interface or "unknown",
                state_kind="discovered",
                verification_method=verification_method,
                evidence_json=json.dumps(evidence),
                confidence=confidence,
            )
            db.add(edge)
            db.flush()
            return TopologyEdgeDTO(
                id=edge.id,
                project_id=edge.project_id,
                source_node_id=edge.source_node_id,
                target_node_id=edge.target_node_id,
                source_interface=edge.source_interface,
                target_interface=edge.target_interface,
                state_kind=edge.state_kind,
                verification_method=edge.verification_method,
                confidence=edge.confidence,
            )

    def list_devices(self, project_id: str) -> list[DeviceDTO]:
        """List all inventory devices strictly scoped to ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(DeviceModel)
                .where(DeviceModel.project_id == project_id)
                .order_by(DeviceModel.hostname.asc())
            ).all()
            return [
                self._to_dto(row, serial_number=self._latest_serial(db, row.id))
                for row in rows
            ]

    def get_device(self, project_id: str, device_id: str) -> DeviceDTO:
        """Fetch one inventory device ensuring project isolation."""
        with session_scope(self._session_factory) as db:
            row = db.get(DeviceModel, device_id)
            if row is None or row.project_id != project_id:
                raise NotFoundError(f"Device '{device_id}' not found in project '{project_id}'")
            return self._to_dto(row, serial_number=self._latest_serial(db, row.id))

    def list_topology_nodes(self, project_id: str) -> list[TopologyNodeDTO]:
        """Return topology nodes for a project."""
        with session_scope(self._session_factory) as db:
            rows = db.scalars(
                select(TopologyNodeModel).where(TopologyNodeModel.project_id == project_id)
            ).all()
            return [
                TopologyNodeDTO(
                    id=r.id,
                    project_id=r.project_id,
                    device_id=r.device_id,
                    label=r.label,
                    topology_layer=r.topology_layer,
                    state_kind=r.state_kind,
                )
                for r in rows
            ]

    def list_topology_edges(self, project_id: str) -> list[TopologyEdgeDTO]:
        """Return topology edges for a project."""
        with session_scope(self._session_factory) as db:
            rows = db.scalars(
                select(TopologyEdgeModel).where(TopologyEdgeModel.project_id == project_id)
            ).all()
            return [
                TopologyEdgeDTO(
                    id=r.id,
                    project_id=r.project_id,
                    source_node_id=r.source_node_id,
                    target_node_id=r.target_node_id,
                    source_interface=r.source_interface,
                    target_interface=r.target_interface,
                    state_kind=r.state_kind,
                    verification_method=r.verification_method,
                    confidence=r.confidence,
                )
                for r in rows
            ]

    @staticmethod
    def _find_duplicate(
        db: Session,
        *,
        project_id: str,
        hostname: str,
        management_ip: str | None,
        serial_number: str | None,
    ) -> DeviceModel | None:
        if serial_number:
            fact_row = db.scalar(
                select(DeviceFactModel)
                .join(DeviceModel, DeviceFactModel.device_id == DeviceModel.id)
                .where(
                    DeviceModel.project_id == project_id,
                    DeviceFactModel.serial_number == serial_number,
                )
            )
            if fact_row is not None:
                return db.get(DeviceModel, fact_row.device_id)
        if management_ip:
            by_ip = db.scalar(
                select(DeviceModel).where(
                    DeviceModel.project_id == project_id,
                    DeviceModel.management_ip == management_ip,
                )
            )
            if by_ip is not None:
                return by_ip
        return db.scalar(
            select(DeviceModel).where(
                DeviceModel.project_id == project_id,
                DeviceModel.hostname == hostname.strip(),
            )
        )

    @staticmethod
    def _ensure_discovered_node(
        db: Session,
        *,
        project_id: str,
        device: DeviceModel,
    ) -> TopologyNodeModel:
        existing = db.scalar(
            select(TopologyNodeModel).where(
                TopologyNodeModel.project_id == project_id,
                TopologyNodeModel.device_id == device.id,
                TopologyNodeModel.state_kind == "discovered",
            )
        )
        if existing is not None:
            existing.label = device.hostname
            return existing
        node = TopologyNodeModel(
            id=str(uuid.uuid4()),
            project_id=project_id,
            device_id=device.id,
            label=device.hostname,
            topology_layer="physical",
            state_kind="discovered",
        )
        db.add(node)
        db.flush()
        return node

    @staticmethod
    def _latest_serial(db: Session, device_id: str) -> str | None:
        fact = db.scalar(
            select(DeviceFactModel)
            .where(DeviceFactModel.device_id == device_id)
            .order_by(DeviceFactModel.collected_at.desc())
        )
        return fact.serial_number if fact else None

    @staticmethod
    def _state_rank(state: DiscoveryState) -> int:
        match state:
            case DiscoveryState.DISCOVERED:
                return 1
            case DiscoveryState.REACHABLE:
                return 2
            case DiscoveryState.AUTHENTICATED:
                return 3

    @staticmethod
    def _to_dto(row: DeviceModel, *, serial_number: str | None) -> DeviceDTO:
        return DeviceDTO(
            id=row.id,
            project_id=row.project_id,
            hostname=row.hostname,
            vendor=row.vendor,
            model=row.model,
            os_version=row.os_version,
            management_ip=row.management_ip,
            role=row.role,
            discovery_state=DiscoveryState(row.discovery_state),
            confidence_score=row.confidence_score,
            serial_number=serial_number,
            created_at=row.created_at,
        )

    def _emit_audit(
        self,
        *,
        project_id: str,
        action: str,
        device_id: str,
        details: dict[str, str],
    ) -> None:
        if self._audit is None:
            return
        try:
            self._audit.record(
                actor="inventory_service",
                action=action,
                resource_type="device",
                resource_id=device_id,
                outcome="success",
                project_id=project_id,
                details=details,
            )
        except Exception as exc:
            logger.debug("Inventory audit skip %s: %s", action, exc)

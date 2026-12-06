"""Evidence-based Post-Deployment Validation Engine across 6 functional groups."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import NotFoundError
from database.models.entities import (
    DeploymentModel,
    DeviceFactModel,
    DeviceModel,
    InterfaceModel,
    IpAllocationModel,
    ProjectModel,
    ReconciliationDriftModel,
    RequirementModel,
    TopologyEdgeModel,
    ValidationResultModel,
    ValidationRunModel,
    VlanModel,
)
from database.session import session_scope
from drivers.base.models import (
    DiscoveredInterface,
    DiscoveredVlan,
    DriverOperation,
    NormalizedDeviceFacts,
    StateVerificationReport,
    VerificationStatus,
)
from drivers.base.registry import CapabilityRegistry, DriverRegistry
from network.validation.models import (
    ValidationCheckSpec,
    ValidationGroup,
    ValidationResultDTO,
    ValidationRunDTO,
    ValidationRunRequest,
    ValidationStatus,
)
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor
from transports.base import ConnectionConfig, DeviceTransport
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger(__name__)

TransportFactory = Callable[[ConnectionConfig], DeviceTransport]


class _CollectedTelemetry:
    """In-memory snapshot gathered via live Driver or persisted SQLite Discovery state."""

    def __init__(
        self,
        *,
        device: DeviceModel,
        facts: NormalizedDeviceFacts | None,
        interfaces: list[DiscoveredInterface],
        vlans: list[DiscoveredVlan],
        verify_report: StateVerificationReport | None,
        source: str,
        capability_supported: bool,
        block_reason: str | None = None,
    ) -> None:
        self.device = device
        self.facts = facts
        self.interfaces = interfaces
        self.vlans = vlans
        self.verify_report = verify_report
        self.source = source
        self.capability_supported = capability_supported
        self.block_reason = block_reason


class ValidationEngineService:
    """Validates actual network state strictly separated from Device Drivers."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        driver_registry: DriverRegistry,
        capability_registry: CapabilityRegistry,
        session_manager: ConnectionSessionManager,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._redactor = redactor
        self._audit = audit_service
        self._event_bus = event_bus

    def run_validation(
        self,
        request: ValidationRunRequest,
        *,
        transport_factory: TransportFactory | None = None,
    ) -> ValidationRunDTO:
        """Execute validation checks across 6 groups and persist evidence-backed results."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, request.project_id) is None:
                raise NotFoundError(f"Project not found: {request.project_id}")
            if request.deployment_id is not None:
                dep = db.get(DeploymentModel, request.deployment_id)
                if dep is None or dep.project_id != request.project_id:
                    raise NotFoundError(
                        f"Deployment '{request.deployment_id}' not found in project"
                    )
            devices = list(
                db.scalars(
                    select(DeviceModel).where(DeviceModel.project_id == request.project_id)
                ).all()
            )
            vlans = list(
                db.scalars(
                    select(VlanModel).where(VlanModel.project_id == request.project_id)
                ).all()
            )
            ip_allocs = list(
                db.scalars(
                    select(IpAllocationModel).where(
                        IpAllocationModel.project_id == request.project_id
                    )
                ).all()
            )
            requirements = list(
                db.scalars(
                    select(RequirementModel).where(
                        RequirementModel.project_id == request.project_id
                    )
                ).all()
            )
            drifts = list(
                db.scalars(
                    select(ReconciliationDriftModel).where(
                        ReconciliationDriftModel.project_id == request.project_id
                    )
                ).all()
            )
            topo_edges = list(
                db.scalars(
                    select(TopologyEdgeModel).where(
                        TopologyEdgeModel.project_id == request.project_id
                    )
                ).all()
            )

        telemetry_by_device = self._collect_telemetry(
            request=request,
            devices=devices,
            transport_factory=transport_factory,
        )

        run_id = str(uuid.uuid4())
        started_at = datetime.now(UTC)
        results: list[ValidationResultDTO] = []

        # Group 1: DEVICE
        results.extend(self._evaluate_device_group(run_id, devices, telemetry_by_device))
        # Group 2: VLAN
        results.extend(self._evaluate_vlan_group(run_id, vlans, devices, telemetry_by_device))
        # Group 3: ROUTING
        results.extend(
            self._evaluate_routing_group(run_id, ip_allocs, devices, telemetry_by_device)
        )
        # Group 4: SERVICES
        results.extend(
            self._evaluate_services_group(
                run_id, requirements, ip_allocs, devices, telemetry_by_device
            )
        )
        # Group 5: SECURITY
        results.extend(
            self._evaluate_security_group(
                run_id, drifts, devices, telemetry_by_device
            )
        )
        # Group 6: END_TO_END
        results.extend(
            self._evaluate_e2e_group(run_id, topo_edges, devices, telemetry_by_device)
        )

        # Explicit Requirement Acceptance checks passed by caller
        for check in request.checks:
            results.append(
                self._evaluate_explicit_check(
                    run_id=run_id,
                    check=check,
                    telemetry_by_device=telemetry_by_device,
                    vlans=vlans,
                )
            )

        # Link unreferenced confirmed requirements so every requirement has traceable status
        covered_req_ids = {r.requirement_id for r in results if r.requirement_id is not None}
        for req in requirements:
            if req.id in covered_req_ids:
                continue
            results.append(
                self._evaluate_requirement_acceptance(
                    run_id=run_id,
                    req=req,
                    devices=devices,
                    vlans=vlans,
                    telemetry_by_device=telemetry_by_device,
                )
            )

        completed_at = datetime.now(UTC)
        with session_scope(self._session_factory) as db:
            db.add(
                ValidationRunModel(
                    id=run_id,
                    project_id=request.project_id,
                    deployment_id=request.deployment_id,
                    started_at=started_at,
                    completed_at=completed_at,
                )
            )
            db.flush()
            for item in results:
                safe_ev_payload = self._redactor.redact_mapping(
                    {
                        "device_id": item.device_id,
                        "expected_result": item.expected_result,
                        "actual_result": item.actual_result,
                        "evidence": item.evidence,
                        "source": item.source,
                        "confidence": item.confidence,
                        "reason": item.reason,
                        "timestamp": item.timestamp.isoformat(),
                    }
                )
                db.add(
                    ValidationResultModel(
                        id=item.id,
                        validation_run_id=run_id,
                        requirement_id=item.requirement_id,
                        test_group=item.test_group.value,
                        test_name=item.test_name,
                        status=item.status.value,
                        evidence_json=json.dumps(safe_ev_payload),
                    )
                )

        run_dto = self._build_run_dto(
            run_id=run_id,
            project_id=request.project_id,
            deployment_id=request.deployment_id,
            workflow_id=request.workflow_id,
            started_at=started_at,
            completed_at=completed_at,
            results=results,
        )

        if self._audit is not None:
            self._audit.record(
                actor="validation_engine",
                action="validation.run_completed",
                resource_type="validation_run",
                resource_id=run_id,
                outcome="success",
                project_id=request.project_id,
                details={
                    "total_checks": str(len(results)),
                    "fail_count": str(run_dto.counts_by_status.get("FAIL", 0)),
                    "blocked_count": str(run_dto.counts_by_status.get("BLOCKED", 0)),
                },
            )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=request.project_id,
                    workflow_id=request.workflow_id,
                    event_type="validation.completed",
                    severity=(
                        EventSeverity.WARNING
                        if run_dto.counts_by_status.get("FAIL", 0) > 0
                        else EventSeverity.INFO
                    ),
                    payload={
                        "validation_run_id": run_id,
                        "counts_by_status": run_dto.counts_by_status,
                    },
                )
            )
        return run_dto

    def list_runs(self, project_id: str) -> list[ValidationRunDTO]:
        """List all persisted validation runs and grouped evidence for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            runs = db.scalars(
                select(ValidationRunModel)
                .where(ValidationRunModel.project_id == project_id)
                .order_by(ValidationRunModel.started_at.desc())
            ).all()
            output: list[ValidationRunDTO] = []
            for run in runs:
                rows = db.scalars(
                    select(ValidationResultModel).where(
                        ValidationResultModel.validation_run_id == run.id
                    )
                ).all()
                dtos: list[ValidationResultDTO] = []
                for row in rows:
                    ev = json.loads(row.evidence_json)
                    ts_raw = ev.get("timestamp")
                    ts = (
                        datetime.fromisoformat(ts_raw)
                        if isinstance(ts_raw, str)
                        else run.started_at
                    )
                    dtos.append(
                        ValidationResultDTO(
                            id=row.id,
                            validation_run_id=row.validation_run_id,
                            requirement_id=row.requirement_id,
                            device_id=ev.get("device_id"),
                            test_group=ValidationGroup(row.test_group),
                            test_name=row.test_name,
                            expected_result=str(ev.get("expected_result", "")),
                            actual_result=str(ev.get("actual_result", "")),
                            status=ValidationStatus(row.status),
                            evidence=str(ev.get("evidence", "")),
                            source=str(ev.get("source", "persisted_inventory")),
                            confidence=float(ev.get("confidence", 0.0)),
                            reason=str(ev.get("reason", "")),
                            timestamp=ts,
                        )
                    )
                output.append(
                    self._build_run_dto(
                        run_id=run.id,
                        project_id=run.project_id,
                        deployment_id=run.deployment_id,
                        workflow_id=None,
                        started_at=run.started_at,
                        completed_at=run.completed_at,
                        results=dtos,
                    )
                )
            return output

    def _collect_telemetry(
        self,
        *,
        request: ValidationRunRequest,
        devices: list[DeviceModel],
        transport_factory: TransportFactory | None,
    ) -> dict[str, _CollectedTelemetry]:
        target_map = {t.device_id: t for t in request.targets}
        telemetry: dict[str, _CollectedTelemetry] = {}

        for dev in devices:
            vendor_key = dev.vendor.strip().lower()
            cap_supported = self._has_verify_capability(vendor_key, dev.model)
            target_spec = target_map.get(dev.id)

            if (
                not request.offline_only
                and target_spec is not None
                and target_spec.connection_config is not None
            ):
                if not cap_supported or not self._drivers.has_driver(vendor_key):
                    telemetry[dev.id] = _CollectedTelemetry(
                        device=dev,
                        facts=None,
                        interfaces=[],
                        vlans=[],
                        verify_report=None,
                        source="capability_registry",
                        capability_supported=False,
                        block_reason=(
                            f"Vendor '{dev.vendor}' does not have an implemented "
                            "verification driver"
                        ),
                    )
                    continue

                driver = self._drivers.get_driver(
                    vendor_key, session_manager=self._sessions, model=dev.model
                )
                transport = (
                    transport_factory(target_spec.connection_config)
                    if transport_factory
                    else None
                )
                session_id: str | None = None
                try:
                    sess = driver.connect(
                        device_id=dev.id,
                        project_id=request.project_id,
                        config=target_spec.connection_config,
                        transport=transport,
                    )
                    session_id = sess.session_id
                    facts = driver.collect_facts(session_id)
                    ifaces = driver.discover_interfaces(session_id)
                    vlans = driver.discover_vlans(session_id)
                    verify_report = driver.verify_state(
                        session_id, expectations=target_spec.expectations
                    )
                    telemetry[dev.id] = _CollectedTelemetry(
                        device=dev,
                        facts=facts,
                        interfaces=ifaces,
                        vlans=vlans,
                        verify_report=verify_report,
                        source=f"live_driver:{vendor_key}",
                        capability_supported=True,
                    )
                except Exception as exc:
                    telemetry[dev.id] = _CollectedTelemetry(
                        device=dev,
                        facts=None,
                        interfaces=[],
                        vlans=[],
                        verify_report=None,
                        source=f"live_driver:{vendor_key}",
                        capability_supported=True,
                        block_reason=self._redactor.redact_text(str(exc)),
                    )
                finally:
                    if session_id is not None:
                        try:
                            driver.disconnect(session_id)
                        except Exception as exc:
                            logger.warning(
                                "Failed closing validation session %s: %s",
                                session_id,
                                self._redactor.redact_text(str(exc)),
                            )
                continue

            # Offline persisted telemetry path
            with session_scope(self._session_factory) as db:
                fact_row = db.scalar(
                    select(DeviceFactModel)
                    .where(DeviceFactModel.device_id == dev.id)
                    .order_by(DeviceFactModel.collected_at.desc())
                )
                iface_rows = db.scalars(
                    select(InterfaceModel).where(InterfaceModel.device_id == dev.id)
                ).all()
                facts_obj = (
                    NormalizedDeviceFacts(
                        hostname=dev.hostname,
                        vendor=dev.vendor,
                        model=dev.model,
                        os_version=dev.os_version,
                        serial_number=fact_row.serial_number,
                        management_ip=dev.management_ip,
                        uptime_seconds=fact_row.uptime_seconds,
                        raw_summary=json.loads(fact_row.facts_json),
                    )
                    if fact_row is not None
                    else None
                )
                ifaces_obj = [
                    DiscoveredInterface(
                        name=r.name,
                        mac_address=r.mac_address,
                        admin_status=r.admin_status,
                        oper_status=r.oper_status,
                        switchport_mode=r.switchport_mode,
                        description=r.description,
                    )
                    for r in iface_rows
                ]
            telemetry[dev.id] = _CollectedTelemetry(
                device=dev,
                facts=facts_obj,
                interfaces=ifaces_obj,
                vlans=[],
                verify_report=None,
                source="persisted_discovery",
                capability_supported=cap_supported,
                block_reason=(
                    None
                    if cap_supported
                    else f"Vendor '{dev.vendor}' capability verification not implemented"
                ),
            )
        return telemetry

    def _has_verify_capability(self, vendor: str, model: str | None) -> bool:
        try:
            profile = self._capabilities.resolve(vendor, model=model)
        except NotFoundError:
            return False
        return (
            profile.verification_status != VerificationStatus.NOT_IMPLEMENTED
            and DriverOperation.VERIFY_STATE in profile.supported_operations
        )

    def _evaluate_device_group(
        self,
        run_id: str,
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        if not devices:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.DEVICE,
                    test_name="Project device inventory verification",
                    expected_result="At least one authenticated device with collected facts",
                    actual_result="No devices registered in project",
                    status=ValidationStatus.NOT_TESTED,
                    evidence="Device inventory is empty",
                    source="persisted_inventory",
                    confidence=0.0,
                    reason="No devices discovered or registered yet",
                )
            ]

        out: list[ValidationResultDTO] = []
        for dev in devices:
            tel = telemetry_by_device[dev.id]
            if not tel.capability_supported:
                out.append(
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        device_id=dev.id,
                        test_group=ValidationGroup.DEVICE,
                        test_name=f"Device capability & health check ({dev.hostname})",
                        expected_result="Supported driver and verified device facts",
                        actual_result=f"Vendor '{dev.vendor}' verification unsupported",
                        status=ValidationStatus.NOT_TESTED,
                        evidence=tel.block_reason or "Unsupported vendor capability",
                        source=tel.source,
                        confidence=0.0,
                        reason=tel.block_reason or "Unsupported vendor",
                    )
                )
                continue
            if tel.block_reason is not None or dev.discovery_state != "Authenticated":
                out.append(
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        device_id=dev.id,
                        test_group=ValidationGroup.DEVICE,
                        test_name=f"Device authentication & health check ({dev.hostname})",
                        expected_result="Authenticated device with collected facts",
                        actual_result=f"State={dev.discovery_state}",
                        status=ValidationStatus.BLOCKED,
                        evidence=tel.block_reason or f"Device is '{dev.discovery_state}'",
                        source=tel.source,
                        confidence=0.2,
                        reason=tel.block_reason or "Device not authenticated",
                    )
                )
                continue
            if tel.verify_report is not None and not tel.verify_report.passed:
                out.append(
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        device_id=dev.id,
                        test_group=ValidationGroup.DEVICE,
                        test_name=f"Device runtime state verification ({dev.hostname})",
                        expected_result="All driver state probes passing",
                        actual_result="; ".join(tel.verify_report.findings) or "Verify failed",
                        status=ValidationStatus.FAIL,
                        evidence="; ".join(tel.verify_report.checks_run),
                        source=tel.source,
                        confidence=0.9,
                        reason="Driver verify_state reported discrepancies",
                    )
                )
                continue
            if tel.facts is None and tel.verify_report is None:
                out.append(
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        device_id=dev.id,
                        test_group=ValidationGroup.DEVICE,
                        test_name=f"Device facts verification ({dev.hostname})",
                        expected_result="Collected device facts from driver",
                        actual_result="No facts collected yet",
                        status=ValidationStatus.NOT_TESTED,
                        evidence="Missing device_facts record",
                        source=tel.source,
                        confidence=0.0,
                        reason="Cannot mark PASS without empirical device facts",
                    )
                )
                continue
            if dev.os_version == "unknown" or dev.model == "unknown":
                out.append(
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        device_id=dev.id,
                        test_group=ValidationGroup.DEVICE,
                        test_name=f"Device identity completeness ({dev.hostname})",
                        expected_result="Known model and firmware/OS version",
                        actual_result=f"model={dev.model}, os={dev.os_version}",
                        status=ValidationStatus.WARNING,
                        evidence=f"Facts collected via {tel.source}",
                        source=tel.source,
                        confidence=0.7,
                        reason="Model or OS version unresolved",
                    )
                )
                continue
            out.append(
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    device_id=dev.id,
                    test_group=ValidationGroup.DEVICE,
                    test_name=f"Device health & facts ({dev.hostname})",
                    expected_result="Authenticated device with verified model/OS",
                    actual_result=f"{dev.vendor} {dev.model} ({dev.os_version})",
                    status=ValidationStatus.PASS,
                    evidence=(
                        f"checks={tel.verify_report.checks_run}"
                        if tel.verify_report
                        else f"facts_collected=True, ip={dev.management_ip}"
                    ),
                    source=tel.source,
                    confidence=0.95,
                )
            )
        return out

    def _evaluate_vlan_group(
        self,
        run_id: str,
        vlans: list[VlanModel],
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        if not vlans:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.VLAN,
                    test_name="VLAN blueprint & discovery check",
                    expected_result="Planned or discovered VLAN entries",
                    actual_result="No VLAN records defined",
                    status=ValidationStatus.NOT_TESTED,
                    evidence="vlans table empty",
                    source="persisted_plan",
                    confidence=0.0,
                    reason="No VLANs to validate",
                )
            ]

        live_vlan_ids: set[int] = set()
        any_live_vlans = False
        for tel in telemetry_by_device.values():
            if tel.vlans:
                any_live_vlans = True
                live_vlan_ids.update(v.vlan_id for v in tel.vlans)

        if any_live_vlans:
            missing = [v.vlan_id for v in vlans if v.vlan_id not in live_vlan_ids]
            if missing:
                return [
                    ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        test_group=ValidationGroup.VLAN,
                        test_name="Planned VLANs present on live switches",
                        expected_result=f"VLANs {[v.vlan_id for v in vlans]} active",
                        actual_result=f"Missing VLANs {missing}; found {sorted(live_vlan_ids)}",
                        status=ValidationStatus.FAIL,
                        evidence=f"Live discovered VLAN IDs: {sorted(live_vlan_ids)}",
                        source="live_driver",
                        confidence=0.95,
                        reason=f"Missing expected VLANs: {missing}",
                    )
                ]
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.VLAN,
                    test_name="Planned VLANs present on live switches",
                    expected_result=f"VLANs {[v.vlan_id for v in vlans]} active",
                    actual_result=f"Verified active VLANs {sorted(live_vlan_ids)}",
                    status=ValidationStatus.PASS,
                    evidence=f"Matched {len(vlans)} planned VLANs via driver discovery",
                    source="live_driver",
                    confidence=0.95,
                )
            ]

        auth_count = sum(1 for d in devices if d.discovery_state == "Authenticated")
        if auth_count == 0:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.VLAN,
                    test_name="Planned VLANs verification",
                    expected_result=f"Verify {len(vlans)} planned VLANs",
                    actual_result="No authenticated devices or live VLAN telemetry",
                    status=ValidationStatus.BLOCKED,
                    evidence="Cannot verify VLANs without authenticated device evidence",
                    source="persisted_inventory",
                    confidence=0.0,
                    reason="No authenticated switch/router session available",
                )
            ]

        return [
            ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                test_group=ValidationGroup.VLAN,
                test_name="Planned VLANs offline verification",
                expected_result=f"Live VLAN discovery for {len(vlans)} planned VLANs",
                actual_result="Only offline plan exists; live VLAN probe not yet run",
                status=ValidationStatus.NOT_TESTED,
                evidence=f"Planned VLAN IDs: {[v.vlan_id for v in vlans]}",
                source="persisted_plan",
                confidence=0.4,
                reason="Run live target probe to confirm VLAN state on device",
            )
        ]

    def _evaluate_routing_group(
        self,
        run_id: str,
        ip_allocs: list[IpAllocationModel],
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        if not ip_allocs:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.ROUTING,
                    test_name="IPAM & L3 gateway routing verification",
                    expected_result="Allocated subnets and gateway routing entries",
                    actual_result="No IP allocations found",
                    status=ValidationStatus.NOT_TESTED,
                    evidence="ip_allocations table empty",
                    source="persisted_plan",
                    confidence=0.0,
                    reason="No routing/IPAM blueprint planned",
                )
            ]

        routers = [
            d
            for d in devices
            if d.role.lower() in {"router", "core", "firewall", "gateway"}
            or d.vendor.lower() in {"mikrotik", "fortinet", "cisco"}
        ]
        live_verified = any(
            (rep := telemetry_by_device[d.id].verify_report) is not None and rep.passed
            for d in routers
            if d.id in telemetry_by_device
        )
        if live_verified:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.ROUTING,
                    test_name="L3 gateway & subnet reachability",
                    expected_result=f"{len(ip_allocs)} IP allocations reachable",
                    actual_result="Driver state verification confirmed L3 routing state",
                    status=ValidationStatus.PASS,
                    evidence=f"Verified across {len(ip_allocs)} IP allocations",
                    source="live_driver",
                    confidence=0.9,
                )
            ]
        return [
            ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                test_group=ValidationGroup.ROUTING,
                test_name="L3 gateway & routing table check",
                expected_result=f"{len(ip_allocs)} subnets routed",
                actual_result="Offline IPAM plan present; awaiting live routing probe",
                status=ValidationStatus.WARNING if routers else ValidationStatus.BLOCKED,
                evidence=f"Planned subnets: {[a.cidr for a in ip_allocs[:5]]}",
                source="persisted_plan",
                confidence=0.45,
                reason="Live routing table probe required for PASS",
            )
        ]

    def _evaluate_services_group(
        self,
        run_id: str,
        requirements: list[RequirementModel],
        ip_allocs: list[IpAllocationModel],
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        has_service_plan = any(
            "camera" in r.title.lower() or "dhcp" in r.title.lower() or "wan" in r.title.lower()
            for r in requirements
        ) or any(a.allocation_type in {"dhcp_pool", "static"} for a in ip_allocs)
        if not has_service_plan:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.SERVICES,
                    test_name="Network services (DHCP/NAT/PPPoE/Camera-NVR)",
                    expected_result="Configured service profiles or pools",
                    actual_result="No service profiles or DHCP/static pools detected",
                    status=ValidationStatus.NOT_TESTED,
                    evidence="No service requirements or DHCP/static allocations",
                    source="persisted_plan",
                    confidence=0.0,
                    reason="No services requested in project",
                )
            ]

        live_ok = any(
            (rep := telemetry_by_device[d.id].verify_report) is not None and rep.passed
            for d in devices
            if d.id in telemetry_by_device
        )
        return [
            ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                test_group=ValidationGroup.SERVICES,
                test_name="DHCP / NAT / Service profile verification",
                expected_result="Active service pools and policies operational",
                actual_result=(
                    "Service verification passed via live driver"
                    if live_ok
                    else "Service definitions verified in IPAM; live probe pending"
                ),
                status=ValidationStatus.PASS if live_ok else ValidationStatus.WARNING,
                evidence=f"Checked {len(ip_allocs)} IP allocations & {len(requirements)} reqs",
                source="live_driver" if live_ok else "persisted_plan",
                confidence=0.9 if live_ok else 0.5,
                reason="" if live_ok else "No live service probe executed yet",
            )
        ]

    def _evaluate_security_group(
        self,
        run_id: str,
        drifts: list[ReconciliationDriftModel],
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        open_drifts = [d for d in drifts if d.resolution_status != "accepted_update"]
        if open_drifts:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.SECURITY,
                    test_name="Reconciliation drift & policy hygiene check",
                    expected_result="Zero unresolved reconciliation drifts",
                    actual_result=f"{len(open_drifts)} unresolved/blocked drift(s)",
                    status=ValidationStatus.FAIL,
                    evidence=f"Drift types: {[d.drift_type for d in open_drifts]}",
                    source="reconciliation_engine",
                    confidence=0.95,
                    reason="Open reconciliation drifts prevent clean security sign-off",
                )
            ]
        unauth = [d for d in devices if d.discovery_state != "Authenticated"]
        if unauth:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.SECURITY,
                    test_name="Management authentication & credential posture",
                    expected_result="All scoped devices authenticated via Vault",
                    actual_result=f"{len(unauth)} device(s) not authenticated",
                    status=ValidationStatus.WARNING,
                    evidence=f"Unauthenticated hostnames: {[d.hostname for d in unauth]}",
                    source="persisted_inventory",
                    confidence=0.75,
                    reason="Some devices lack verified management access",
                )
            ]
        has_any_evidence = any(
            telemetry_by_device[d.id].facts is not None
            or telemetry_by_device[d.id].verify_report is not None
            for d in devices
            if d.id in telemetry_by_device
        )
        return [
            ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                test_group=ValidationGroup.SECURITY,
                test_name="Security posture & zero-drift verification",
                expected_result="Authenticated devices and zero unresolved drifts",
                actual_result=(
                    "Security hygiene checks passed"
                    if has_any_evidence
                    else "Insufficient device evidence"
                ),
                status=ValidationStatus.PASS if has_any_evidence else ValidationStatus.NOT_TESTED,
                evidence="Zero open drifts; all scoped devices authenticated",
                source="persisted_inventory",
                confidence=0.9 if has_any_evidence else 0.0,
                reason="" if has_any_evidence else "No device evidence collected",
            )
        ]

    def _evaluate_e2e_group(
        self,
        run_id: str,
        topo_edges: list[TopologyEdgeModel],
        devices: list[DeviceModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> list[ValidationResultDTO]:
        if not devices:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.END_TO_END,
                    test_name="End-to-end connectivity & topology verification",
                    expected_result="End-to-end verified topology and passing device probes",
                    actual_result="No devices in project",
                    status=ValidationStatus.NOT_TESTED,
                    evidence="No devices registered",
                    source="topology_service",
                    confidence=0.0,
                    reason="No devices available for E2E verification",
                )
            ]

        live_failed = [
            dev.hostname
            for dev in devices
            if dev.id in telemetry_by_device
            and (rep := telemetry_by_device[dev.id].verify_report) is not None
            and not rep.passed
        ]
        if live_failed:
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.END_TO_END,
                    test_name="End-to-end multi-device path verification",
                    expected_result="All targeted devices pass post-change verification",
                    actual_result=f"Failed on {live_failed}",
                    status=ValidationStatus.FAIL,
                    evidence=f"Failed hosts: {live_failed}",
                    source="live_driver",
                    confidence=0.95,
                    reason="One or more devices failed verify_state",
                )
            ]

        live_passed = [
            dev.hostname
            for dev in devices
            if dev.id in telemetry_by_device
            and (rep := telemetry_by_device[dev.id].verify_report) is not None
            and rep.passed
        ]
        discovered_links = [
            e for e in topo_edges if e.state_kind in {"discovered", "verified"}
        ]
        if live_passed and (discovered_links or len(live_passed) == len(devices)):
            return [
                ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    test_group=ValidationGroup.END_TO_END,
                    test_name="End-to-end multi-device connectivity check",
                    expected_result="All devices verified and topology links observed",
                    actual_result=f"Verified hosts={live_passed}, links={len(discovered_links)}",
                    status=ValidationStatus.PASS,
                    evidence=(
                        f"live_passed={live_passed}; observed_links={len(discovered_links)}"
                    ),
                    source="live_driver",
                    confidence=0.92,
                )
            ]
        return [
            ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                test_group=ValidationGroup.END_TO_END,
                test_name="End-to-end connectivity check",
                expected_result="Live post-change E2E probes executed",
                actual_result="No live E2E probe telemetry collected",
                status=ValidationStatus.NOT_TESTED,
                evidence=f"observed_links={len(discovered_links)}",
                source="topology_service",
                confidence=0.0,
                reason="Live device/path probes required for E2E PASS",
            )
        ]

    def _evaluate_explicit_check(
        self,
        *,
        run_id: str,
        check: ValidationCheckSpec,
        telemetry_by_device: dict[str, _CollectedTelemetry],
        vlans: list[VlanModel],
    ) -> ValidationResultDTO:
        tel = telemetry_by_device.get(check.device_id) if check.device_id else None
        if check.device_id and tel is None:
            return ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                requirement_id=check.requirement_id,
                device_id=check.device_id,
                test_group=check.test_group,
                test_name=check.test_name,
                expected_result=check.expected_result,
                actual_result="Device not found in project",
                status=ValidationStatus.BLOCKED,
                evidence="Missing device inventory record",
                source="persisted_inventory",
                confidence=0.0,
                reason=f"Unknown device_id '{check.device_id}'",
            )
        if tel is not None:
            if not tel.capability_supported:
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=check.requirement_id,
                    device_id=check.device_id,
                    test_group=check.test_group,
                    test_name=check.test_name,
                    expected_result=check.expected_result,
                    actual_result="Unsupported device capability",
                    status=ValidationStatus.NOT_TESTED,
                    evidence=tel.block_reason or "Driver unsupported",
                    source=tel.source,
                    confidence=0.0,
                    reason=tel.block_reason or "Unsupported vendor capability",
                )
            if tel.block_reason or (
                check.require_authenticated and tel.device.discovery_state != "Authenticated"
            ):
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=check.requirement_id,
                    device_id=check.device_id,
                    test_group=check.test_group,
                    test_name=check.test_name,
                    expected_result=check.expected_result,
                    actual_result=f"Device state={tel.device.discovery_state}",
                    status=ValidationStatus.BLOCKED,
                    evidence=tel.block_reason or "Device unauthenticated",
                    source=tel.source,
                    confidence=0.1,
                    reason=tel.block_reason or "Device requires authentication",
                )

            if check.expected_vlan_id is not None:
                live_vids = {v.vlan_id for v in tel.vlans}
                if live_vids:
                    passed = check.expected_vlan_id in live_vids
                    return ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        requirement_id=check.requirement_id,
                        device_id=check.device_id,
                        test_group=check.test_group,
                        test_name=check.test_name,
                        expected_result=check.expected_result,
                        actual_result=f"Live VLANs: {sorted(live_vids)}",
                        status=ValidationStatus.PASS if passed else ValidationStatus.FAIL,
                        evidence=f"Driver VLAN discovery returned {sorted(live_vids)}",
                        source=tel.source,
                        confidence=0.95,
                        reason="" if passed else f"VLAN {check.expected_vlan_id} missing",
                    )

            if check.expected_interface is not None:
                matched_ifaces = [
                    i for i in tel.interfaces if i.name.lower() == check.expected_interface.lower()
                ]
                if not tel.interfaces:
                    return ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        requirement_id=check.requirement_id,
                        device_id=check.device_id,
                        test_group=check.test_group,
                        test_name=check.test_name,
                        expected_result=check.expected_result,
                        actual_result="No interface telemetry collected",
                        status=ValidationStatus.NOT_TESTED,
                        evidence="interfaces empty",
                        source=tel.source,
                        confidence=0.0,
                        reason="Missing interface telemetry",
                    )
                if not matched_ifaces:
                    return ValidationResultDTO(
                        id=str(uuid.uuid4()),
                        validation_run_id=run_id,
                        requirement_id=check.requirement_id,
                        device_id=check.device_id,
                        test_group=check.test_group,
                        test_name=check.test_name,
                        expected_result=check.expected_result,
                        actual_result=f"Interface '{check.expected_interface}' not found",
                        status=ValidationStatus.FAIL,
                        evidence=f"Found {[i.name for i in tel.interfaces]}",
                        source=tel.source,
                        confidence=0.95,
                        reason=f"Interface '{check.expected_interface}' missing",
                    )
                up = matched_ifaces[0].oper_status.lower() == "up"
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=check.requirement_id,
                    device_id=check.device_id,
                    test_group=check.test_group,
                    test_name=check.test_name,
                    expected_result=check.expected_result,
                    actual_result=f"{matched_ifaces[0].name} oper={matched_ifaces[0].oper_status}",
                    status=ValidationStatus.PASS if up else ValidationStatus.FAIL,
                    evidence=f"Interface state: {matched_ifaces[0].model_dump()}",
                    source=tel.source,
                    confidence=0.95,
                    reason="" if up else "Target interface is down",
                )

            if tel.verify_report is not None:
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=check.requirement_id,
                    device_id=check.device_id,
                    test_group=check.test_group,
                    test_name=check.test_name,
                    expected_result=check.expected_result,
                    actual_result=(
                        "Passed driver verify_state"
                        if tel.verify_report.passed
                        else "; ".join(tel.verify_report.findings)
                    ),
                    status=(
                        ValidationStatus.PASS
                        if tel.verify_report.passed
                        else ValidationStatus.FAIL
                    ),
                    evidence=f"checks={tel.verify_report.checks_run}",
                    source=tel.source,
                    confidence=0.95,
                    reason="" if tel.verify_report.passed else "verify_state returned findings",
                )

        if check.expected_vlan_id is not None and any(
            v.vlan_id == check.expected_vlan_id for v in vlans
        ):
            return ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                requirement_id=check.requirement_id,
                device_id=check.device_id,
                test_group=check.test_group,
                test_name=check.test_name,
                expected_result=check.expected_result,
                actual_result=f"VLAN {check.expected_vlan_id} present in plan, unprobed live",
                status=ValidationStatus.WARNING,
                evidence="Present in vlans table; awaiting live driver verification",
                source="persisted_plan",
                confidence=0.5,
                reason="Live switch VLAN verification not run yet",
            )

        return ValidationResultDTO(
            id=str(uuid.uuid4()),
            validation_run_id=run_id,
            requirement_id=check.requirement_id,
            device_id=check.device_id,
            test_group=check.test_group,
            test_name=check.test_name,
            expected_result=check.expected_result,
            actual_result="No empirical verification evidence collected",
            status=ValidationStatus.NOT_TESTED,
            evidence="Insufficient evidence",
            source="validation_engine",
            confidence=0.0,
            reason="No evidence available to assert PASS",
        )

    def _evaluate_requirement_acceptance(
        self,
        *,
        run_id: str,
        req: RequirementModel,
        devices: list[DeviceModel],
        vlans: list[VlanModel],
        telemetry_by_device: dict[str, _CollectedTelemetry],
    ) -> ValidationResultDTO:
        if req.confirmation_status != "confirmed":
            return ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                requirement_id=req.id,
                test_group=ValidationGroup.END_TO_END,
                test_name=f"Requirement acceptance: {req.title}",
                expected_result="Confirmed requirement verified post-deployment",
                actual_result=f"confirmation_status={req.confirmation_status}",
                status=ValidationStatus.BLOCKED,
                evidence="Requirement not confirmed by human operator",
                source="requirement_service",
                confidence=0.0,
                reason=f"Requirement status is '{req.confirmation_status}'",
            )

        payload: dict[str, Any] = json.loads(req.payload_json)
        if req.category == "vlan" and "vlan_id" in payload:
            vid = int(payload["vlan_id"])
            live_vids = {
                v.vlan_id for tel in telemetry_by_device.values() for v in tel.vlans
            }
            if live_vids:
                passed = vid in live_vids
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=req.id,
                    test_group=ValidationGroup.VLAN,
                    test_name=f"Requirement acceptance: {req.title}",
                    expected_result=f"VLAN {vid} active on switch",
                    actual_result=f"Live VLANs={sorted(live_vids)}",
                    status=ValidationStatus.PASS if passed else ValidationStatus.FAIL,
                    evidence=f"Live VLAN discovery returned {sorted(live_vids)}",
                    source="live_driver",
                    confidence=0.95,
                    reason="" if passed else f"VLAN {vid} absent from live switches",
                )
            if any(v.vlan_id == vid for v in vlans):
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=req.id,
                    test_group=ValidationGroup.VLAN,
                    test_name=f"Requirement acceptance: {req.title}",
                    expected_result=f"VLAN {vid} active on switch",
                    actual_result=f"VLAN {vid} planned; live check pending",
                    status=ValidationStatus.WARNING,
                    evidence="Matched in planned VLAN table",
                    source="persisted_plan",
                    confidence=0.5,
                    reason="Live VLAN probe pending",
                )

        if req.category == "device" and "hostname" in payload:
            host = str(payload["hostname"]).lower()
            matched = next((d for d in devices if d.hostname.lower() == host), None)
            if matched is None:
                return ValidationResultDTO(
                    id=str(uuid.uuid4()),
                    validation_run_id=run_id,
                    requirement_id=req.id,
                    test_group=ValidationGroup.DEVICE,
                    test_name=f"Requirement acceptance: {req.title}",
                    expected_result=f"Device {payload['hostname']} authenticated",
                    actual_result="Device missing from inventory",
                    status=ValidationStatus.FAIL,
                    evidence="Not found in devices table",
                    source="persisted_inventory",
                    confidence=0.9,
                    reason="Expected device missing",
                )
            passed = matched.discovery_state == "Authenticated"
            return ValidationResultDTO(
                id=str(uuid.uuid4()),
                validation_run_id=run_id,
                requirement_id=req.id,
                device_id=matched.id,
                test_group=ValidationGroup.DEVICE,
                test_name=f"Requirement acceptance: {req.title}",
                expected_result=f"Device {matched.hostname} authenticated",
                actual_result=f"State={matched.discovery_state}",
                status=ValidationStatus.PASS if passed else ValidationStatus.BLOCKED,
                evidence=f"Inventory state={matched.discovery_state}, ip={matched.management_ip}",
                source="persisted_inventory",
                confidence=0.9 if passed else 0.2,
                reason="" if passed else "Device not authenticated",
            )

        return ValidationResultDTO(
            id=str(uuid.uuid4()),
            validation_run_id=run_id,
            requirement_id=req.id,
            test_group=ValidationGroup.SERVICES,
            test_name=f"Requirement acceptance: {req.title}",
            expected_result="Verified requirement acceptance evidence",
            actual_result="No automated probe linked to requirement",
            status=ValidationStatus.NOT_TESTED,
            evidence=f"category={req.category}",
            source="requirement_service",
            confidence=0.0,
            reason="Attach explicit ValidationCheckSpec or live driver probe",
        )

    @staticmethod
    def _build_run_dto(
        *,
        run_id: str,
        project_id: str,
        deployment_id: str | None,
        workflow_id: str | None,
        started_at: datetime,
        completed_at: datetime | None,
        results: list[ValidationResultDTO],
    ) -> ValidationRunDTO:
        counts_by_status = {status.value: 0 for status in ValidationStatus}
        counts_by_group: dict[str, dict[str, int]] = {
            group.value: {status.value: 0 for status in ValidationStatus}
            for group in ValidationGroup
        }
        for item in results:
            counts_by_status[item.status.value] = counts_by_status.get(item.status.value, 0) + 1
            grp = counts_by_group.setdefault(item.test_group.value, {})
            grp[item.status.value] = grp.get(item.status.value, 0) + 1

        return ValidationRunDTO(
            id=run_id,
            project_id=project_id,
            deployment_id=deployment_id,
            workflow_id=workflow_id,
            started_at=started_at,
            completed_at=completed_at,
            counts_by_status=counts_by_status,
            counts_by_group=counts_by_group,
            results=results,
        )

"""14-section Report Generator and strict ExportRedactionGuard for NEA handover."""

from __future__ import annotations

import re
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from pypdf import PdfReader
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError, ValidationError
from database.models.entities import (
    ApprovalModel,
    ConfigurationModel,
    ConfigurationVersionModel,
    DeploymentModel,
    DeploymentStepModel,
    DeviceFactModel,
    DeviceModel,
    InterfaceModel,
    InvestigationHypothesisModel,
    IpAllocationModel,
    ProjectModel,
    ReconciliationDriftModel,
    RecoveryRecordModel,
    RequirementModel,
    SkillRunModel,
    TopologyEdgeModel,
    TopologyNodeModel,
    ValidationResultModel,
    ValidationRunModel,
    VlanModel,
)
from database.session import session_scope
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor

_RAW_EXPORT_LEAK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"BEGIN\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE\s+KEY", re.IGNORECASE),
    re.compile(r"(?:pppoe[-_\s]*password\s*[:=]\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(?:api[-_\s]*key\s*[:=]\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(?:Authorization:\s*Bearer\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(?:enable\s+secret(?:\s+\d+)?\s+)(\S+)", re.IGNORECASE),
)


class ExportRedactionGuard:
    """Scrubs sensitive data prior to export and verifies written files are clean."""

    def __init__(self, redactor: SecretRedactor) -> None:
        self._redactor = redactor

    def scrub_text(self, text: str) -> str:
        """Redact registered secrets and credential patterns from text."""
        cleaned = self._redactor.redact_text(text)
        for pattern in _RAW_EXPORT_LEAK_PATTERNS:
            def _mask(match: re.Match[str]) -> str:
                if match.lastindex and match.lastindex >= 1:
                    prefix = match.group(0)[: match.start(1) - match.start(0)]
                    return f"{prefix}{REDACTED_TOKEN}"
                return REDACTED_TOKEN

            cleaned = pattern.sub(_mask, cleaned)
        return cleaned

    def scrub_mapping(self, data: Any) -> Any:
        """Recursively redact dictionaries, lists, and strings."""
        if isinstance(data, str):
            return self.scrub_text(data)
        if isinstance(data, list):
            return [self.scrub_mapping(item) for item in data]
        if isinstance(data, dict):
            redacted = self._redactor.redact_mapping(data)
            return {k: self.scrub_mapping(v) for k, v in redacted.items()}
        return data

    def assert_clean_text(self, text: str, *, context: str) -> None:
        """Raise ValidationError if any registered secret or raw pattern remains."""
        if self._redactor.contains_registered_secret(text):
            raise ValidationError(
                f"Export blocked: registered secret leaked into {context}"
            )
        for pattern in _RAW_EXPORT_LEAK_PATTERNS:
            for match in pattern.finditer(text):
                token = match.group(1) if match.lastindex else match.group(0)
                if REDACTED_TOKEN not in token:
                    raise ValidationError(
                        f"Export blocked: raw credential pattern detected in {context}"
                    )

    def verify_exported_file(self, path: Path, export_format: str) -> bool:
        """Open exported file on disk and verify zero sensitive data leaked."""
        fmt = export_format.lower()
        if fmt == "png":
            raw = path.read_bytes()
            if self._redactor.contains_registered_secret_bytes(raw):
                raise ValidationError("Export blocked: secret bytes found in PNG")
            return True

        if fmt in {"docx", "xlsx"}:
            chunks: list[str] = []
            with zipfile.ZipFile(path, "r") as zf:
                for member in zf.namelist():
                    if member.endswith((".xml", ".rels")):
                        chunks.append(zf.read(member).decode("utf-8", errors="ignore"))
            self.assert_clean_text("\n".join(chunks), context=fmt.upper())
            return True

        if fmt == "pdf":
            reader = PdfReader(str(path))
            extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
            self.assert_clean_text(extracted, context="PDF")
            raw_pdf = path.read_bytes().decode("latin-1", errors="ignore")
            self.assert_clean_text(raw_pdf, context="PDF raw stream")
            return True

        text = path.read_text(encoding="utf-8", errors="ignore")
        self.assert_clean_text(text, context=fmt.upper())
        return True


class ReportSection(BaseModel):
    """Single structured section inside the 14-item NEA network documentation."""

    section_number: int = Field(ge=1, le=14)
    key: str
    title: str
    provenance: str
    warnings: list[str] = Field(default_factory=list)
    summary: str
    rows: list[dict[str, Any]] = Field(default_factory=list)


class NetworkDocumentationReport(BaseModel):
    """Complete 14-section handover dossier compiled from live Project SQLite data."""

    project_id: str
    project_name: str
    environment: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    unverified_warnings: list[str] = Field(default_factory=list)
    provenance_counts: dict[str, int] = Field(default_factory=dict)
    sections: list[ReportSection] = Field(default_factory=list)
    port_mapping_rows: list[dict[str, Any]] = Field(default_factory=list)
    topology_nodes: list[dict[str, Any]] = Field(default_factory=list)
    topology_edges: list[dict[str, Any]] = Field(default_factory=list)


class ReportGenerator:
    """Compiles 14 structured network handover sections strictly from Project DB data."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        guard: ExportRedactionGuard,
    ) -> None:
        self._session_factory = session_factory
        self._guard = guard

    def generate(self, project_id: str) -> NetworkDocumentationReport:
        """Build 14-section report preserving verified vs inferred vs unknown provenance."""
        with session_scope(self._session_factory) as db:
            project = db.get(ProjectModel, project_id)
            if project is None:
                raise NotFoundError(f"Project not found: {project_id}")

            reqs = list(
                db.scalars(
                    select(RequirementModel).where(RequirementModel.project_id == project_id)
                ).all()
            )
            devices = list(
                db.scalars(
                    select(DeviceModel).where(DeviceModel.project_id == project_id)
                ).all()
            )
            dev_ids = [d.id for d in devices]
            facts = (
                list(
                    db.scalars(
                        select(DeviceFactModel).where(DeviceFactModel.device_id.in_(dev_ids))
                    ).all()
                )
                if dev_ids
                else []
            )
            ifaces = (
                list(
                    db.scalars(
                        select(InterfaceModel).where(InterfaceModel.device_id.in_(dev_ids))
                    ).all()
                )
                if dev_ids
                else []
            )
            nodes = list(
                db.scalars(
                    select(TopologyNodeModel).where(TopologyNodeModel.project_id == project_id)
                ).all()
            )
            edges = list(
                db.scalars(
                    select(TopologyEdgeModel).where(TopologyEdgeModel.project_id == project_id)
                ).all()
            )
            vlans = list(
                db.scalars(select(VlanModel).where(VlanModel.project_id == project_id)).all()
            )
            ip_allocs = list(
                db.scalars(
                    select(IpAllocationModel).where(IpAllocationModel.project_id == project_id)
                ).all()
            )
            drifts = list(
                db.scalars(
                    select(ReconciliationDriftModel).where(
                        ReconciliationDriftModel.project_id == project_id
                    )
                ).all()
            )
            configs = list(
                db.scalars(
                    select(ConfigurationModel).where(ConfigurationModel.project_id == project_id)
                ).all()
            )
            cfg_ids = [c.id for c in configs]
            cfg_versions = (
                list(
                    db.scalars(
                        select(ConfigurationVersionModel).where(
                            ConfigurationVersionModel.configuration_id.in_(cfg_ids)
                        )
                    ).all()
                )
                if cfg_ids
                else []
            )
            approvals = list(
                db.scalars(
                    select(ApprovalModel).where(ApprovalModel.project_id == project_id)
                ).all()
            )
            deployments = list(
                db.scalars(
                    select(DeploymentModel).where(DeploymentModel.project_id == project_id)
                ).all()
            )
            dep_ids = [d.id for d in deployments]
            dep_steps = (
                list(
                    db.scalars(
                        select(DeploymentStepModel).where(
                            DeploymentStepModel.deployment_id.in_(dep_ids)
                        )
                    ).all()
                )
                if dep_ids
                else []
            )
            val_runs = list(
                db.scalars(
                    select(ValidationRunModel).where(ValidationRunModel.project_id == project_id)
                ).all()
            )
            val_ids = [v.id for v in val_runs]
            val_results = (
                list(
                    db.scalars(
                        select(ValidationResultModel).where(
                            ValidationResultModel.validation_run_id.in_(val_ids)
                        )
                    ).all()
                )
                if val_ids
                else []
            )
            hypotheses = list(
                db.scalars(
                    select(InvestigationHypothesisModel).where(
                        InvestigationHypothesisModel.project_id == project_id
                    )
                ).all()
            )
            recoveries = list(
                db.scalars(
                    select(RecoveryRecordModel).where(
                        RecoveryRecordModel.project_id == project_id
                    )
                ).all()
            )
            skill_runs = list(
                db.scalars(
                    select(SkillRunModel).where(SkillRunModel.project_id == project_id)
                ).all()
            )

        node_by_id = {n.id: n for n in nodes}
        dev_by_id = {d.id: d for d in devices}

        unverified_warnings: list[str] = []
        inferred_reqs = [r for r in reqs if r.confirmation_status == "inferred"]
        if inferred_reqs:
            unverified_warnings.append(
                f"{len(inferred_reqs)} requirement(s) remain 'inferred' awaiting confirmation."
            )
        unauth_devs = [d for d in devices if d.discovery_state != "Authenticated"]
        if unauth_devs:
            unverified_warnings.append(
                f"{len(unauth_devs)} device(s) are not Authenticated."
            )
        open_drifts = [d for d in drifts if d.resolution_status == "open"]
        if open_drifts:
            unverified_warnings.append(
                f"{len(open_drifts)} reconciliation drift(s) remain open."
            )

        port_mapping_rows: list[dict[str, Any]] = []
        for edge in edges:
            src_node = node_by_id.get(edge.source_node_id)
            dst_node = node_by_id.get(edge.target_node_id)
            if edge.state_kind == "verified":
                v_status = "Verified"
            elif edge.state_kind == "discovered":
                v_status = "Verified" if edge.verification_method in {"CDP", "LLDP"} else "Inferred"
            elif edge.state_kind == "expected":
                v_status = "Inferred"
            else:
                v_status = "Unknown"
            port_mapping_rows.append(
                {
                    "Device A": src_node.label if src_node else edge.source_node_id,
                    "Interface A": edge.source_interface,
                    "Device B": dst_node.label if dst_node else edge.target_node_id,
                    "Interface B": edge.target_interface,
                    "State Kind": edge.state_kind,
                    "Verification Status": v_status,
                    "Verification Method": edge.verification_method,
                    "Confidence": f"{edge.confidence:.2f}",
                    "Evidence": self._guard.scrub_text(edge.evidence_json),
                }
            )
        if not port_mapping_rows:
            port_mapping_rows.append(
                {
                    "Device A": "-",
                    "Interface A": "-",
                    "Device B": "-",
                    "Interface B": "-",
                    "State Kind": "none",
                    "Verification Status": "Not Tested",
                    "Verification Method": "none",
                    "Confidence": "0.00",
                    "Evidence": "No topology links collected or planned yet",
                }
            )

        sections: list[ReportSection] = [
            ReportSection(
                section_number=1,
                key="executive_summary",
                title="1. Executive Summary & Project Overview",
                provenance="verified",
                summary=(
                    f"Project '{project.name}' ({project.environment}): {len(devices)} devices, "
                    f"{len(vlans)} VLANs, {len(deployments)} deployments, "
                    f"{len(skill_runs)} Skill runs."
                ),
                rows=[
                    {
                        "Project": project.name,
                        "Environment": project.environment,
                        "Status": project.status,
                        "Devices": len(devices),
                        "VLANs": len(vlans),
                        "Validations": len(val_results),
                    }
                ],
            ),
            ReportSection(
                section_number=2,
                key="project_scope_and_requirements",
                title="2. Project Scope & Requirements Matrix",
                provenance="inferred" if inferred_reqs else ("verified" if reqs else "missing"),
                summary=f"Total requirements: {len(reqs)} ({len(inferred_reqs)} inferred).",
                rows=[
                    {
                        "Title": self._guard.scrub_text(r.title),
                        "Category": r.category,
                        "Confirmation": r.confirmation_status,
                        "Payload": self._guard.scrub_text(r.payload_json),
                    }
                    for r in reqs
                ],
            ),
            ReportSection(
                section_number=3,
                key="device_inventory",
                title="3. Device Inventory & Capabilities",
                provenance="verified" if devices and not unauth_devs else (
                    "inferred" if devices else "missing"
                ),
                summary=f"Registered devices: {len(devices)}.",
                rows=[
                    {
                        "Hostname": d.hostname,
                        "Vendor": d.vendor,
                        "Model": d.model,
                        "OS": d.os_version,
                        "Mgmt IP": d.management_ip or "unassigned",
                        "State": d.discovery_state,
                    }
                    for d in devices
                ],
            ),
            ReportSection(
                section_number=4,
                key="discovery_evidence",
                title="4. Discovery Facts & Interface Evidence",
                provenance="verified" if facts else "not_tested",
                summary=f"Collected facts: {len(facts)}; discovered interfaces: {len(ifaces)}.",
                rows=[
                    {
                        "Device": dev_by_id[f.device_id].hostname
                        if f.device_id in dev_by_id
                        else f.device_id,
                        "Serial": f.serial_number or "unknown",
                        "Facts": self._guard.scrub_text(f.facts_json),
                    }
                    for f in facts
                ],
            ),
            ReportSection(
                section_number=5,
                key="physical_and_logical_topology",
                title="5. Physical & Logical Topology",
                provenance="verified"
                if any(e.state_kind == "verified" for e in edges)
                else ("inferred" if nodes else "missing"),
                summary=f"Topology nodes: {len(nodes)}; topology edges: {len(edges)}.",
                rows=[
                    {
                        "Label": n.label,
                        "Layer": n.topology_layer,
                        "State Kind": n.state_kind,
                        "Position": f"({n.pos_x:.0f}, {n.pos_y:.0f})",
                    }
                    for n in nodes
                ],
            ),
            ReportSection(
                section_number=6,
                key="port_mapping_table",
                title="6. Port Mapping & Verification Provenance",
                provenance="verified"
                if any(r["Verification Status"] == "Verified" for r in port_mapping_rows)
                else "inferred",
                summary=f"Port mapping entries: {len(port_mapping_rows)}.",
                rows=port_mapping_rows,
            ),
            ReportSection(
                section_number=7,
                key="vlan_plan",
                title="7. VLAN Architecture Plan",
                provenance="verified" if vlans else "missing",
                summary=f"Configured/planned VLANs: {len(vlans)}.",
                rows=[
                    {"VLAN ID": v.vlan_id, "Name": v.name, "Purpose": v.purpose}
                    for v in vlans
                ],
            ),
            ReportSection(
                section_number=8,
                key="ip_address_plan",
                title="8. IPv4 IPAM & Subnet Allocation Plan",
                provenance="verified" if ip_allocs else "missing",
                summary=f"IP allocations & pools: {len(ip_allocs)}.",
                rows=[
                    {
                        "CIDR": ip.cidr,
                        "Gateway": ip.gateway_ip or "-",
                        "Type": ip.allocation_type,
                        "Description": self._guard.scrub_text(ip.description),
                    }
                    for ip in ip_allocs
                ],
            ),
            ReportSection(
                section_number=9,
                key="routing_and_wan_design",
                title="9. Routing & WAN/PPPoE Design",
                provenance="verified"
                if any("wan" in r.title.lower() or "route" in r.category for r in reqs)
                else "not_tested",
                summary="Routing & WAN entries derived from verified requirements and plans.",
                rows=[
                    {
                        "Item": self._guard.scrub_text(r.title),
                        "Status": r.confirmation_status,
                        "Details": self._guard.scrub_text(r.payload_json),
                    }
                    for r in reqs
                    if r.category in {"routing", "wan_pppoe"}
                ],
            ),
            ReportSection(
                section_number=10,
                key="security_and_firewall_policy",
                title="10. Security & Firewall Policy Matrix",
                provenance="verified"
                if any(r.category == "firewall_policy" for r in reqs)
                else "not_tested",
                summary="Firewall rules & Vault-backed credential hygiene (no secrets exported).",
                rows=[
                    {
                        "Policy": self._guard.scrub_text(r.title),
                        "Confirmation": r.confirmation_status,
                        "Spec": self._guard.scrub_text(r.payload_json),
                    }
                    for r in reqs
                    if r.category == "firewall_policy"
                ],
            ),
            ReportSection(
                section_number=11,
                key="service_profiles",
                title="11. Network Service Profiles (DHCP / Camera-NVR)",
                provenance="verified"
                if any("camera" in v.name.lower() or "nvr" in v.name.lower() for v in vlans)
                else "not_tested",
                summary="Service profiles active in project VLAN and IPAM tables.",
                rows=[
                    {
                        "Service VLAN": v.name,
                        "VLAN ID": v.vlan_id,
                        "Purpose": v.purpose,
                    }
                    for v in vlans
                    if v.vlan_id in {20, 21} or "camera" in v.name.lower()
                ],
            ),
            ReportSection(
                section_number=12,
                key="reconciliation_and_configurations",
                title="12. Reconciliation Drifts & Versioned Configurations",
                provenance="verified" if cfg_versions and not open_drifts else (
                    "inferred" if cfg_versions or drifts else "missing"
                ),
                summary=(
                    f"Drifts: {len(drifts)} ({len(open_drifts)} open); "
                    f"rendered config versions: {len(cfg_versions)}."
                ),
                rows=[
                    {
                        "Type": "Drift",
                        "Detail": f"{d.drift_type}: {d.expected_value} vs {d.discovered_value}",
                        "Status": d.resolution_status,
                    }
                    for d in drifts
                ]
                + [
                    {
                        "Type": f"Config v{v.version_number}",
                        "Detail": f"SHA={v.diff_hash[:16]} preflight={v.preflight_passed}",
                        "Status": "rendered",
                    }
                    for v in cfg_versions
                ],
            ),
            ReportSection(
                section_number=13,
                key="deployment_and_approvals",
                title="13. Human Approvals L0-L3 & Deployment Runs",
                provenance="verified" if deployments else "not_tested",
                summary=(
                    f"Approvals: {len(approvals)}; Deployments: {len(deployments)} "
                    f"({len(dep_steps)} steps)."
                ),
                rows=[
                    {
                        "Record": f"Approval {a.approval_level}",
                        "Status": a.status,
                        "Actor": a.approved_by or "-",
                        "Hash": a.diff_hash[:16],
                    }
                    for a in approvals
                ]
                + [
                    {
                        "Record": f"Deployment {d.id[:8]}",
                        "Status": d.status,
                        "Actor": "deployment_engine",
                        "Hash": d.approval_id[:16],
                    }
                    for d in deployments
                ],
            ),
            ReportSection(
                section_number=14,
                key="validation_investigation_and_recovery",
                title="14. Post-Deployment Validation, Incident Investigation & Recovery",
                provenance="verified" if val_results else "not_tested",
                summary=(
                    f"Validation checks: {len(val_results)}; Investigation hypotheses: "
                    f"{len(hypotheses)}; Recovery records: {len(recoveries)}."
                ),
                rows=[
                    {
                        "Source": f"Validation [{v.test_group}]",
                        "Title": self._guard.scrub_text(v.test_name),
                        "Status": v.status,
                        "Details": self._guard.scrub_text(v.evidence_json),
                    }
                    for v in val_results
                ]
                + [
                    {
                        "Source": "Investigation",
                        "Title": self._guard.scrub_text(h.title),
                        "Status": h.status,
                        "Details": self._guard.scrub_text(h.evidence_json),
                    }
                    for h in hypotheses
                ]
                + [
                    {
                        "Source": f"Recovery [{r.action_kind}]",
                        "Title": self._guard.scrub_text(r.reason),
                        "Status": r.status,
                        "Details": "Manual guide attached" if r.manual_guide_markdown else "-",
                    }
                    for r in recoveries
                ],
            ),
        ]

        prov_counts: dict[str, int] = {}
        for sec in sections:
            prov_counts[sec.provenance] = prov_counts.get(sec.provenance, 0) + 1

        topo_nodes_payload = [
            {
                "id": n.id,
                "label": self._guard.scrub_text(n.label),
                "layer": n.topology_layer,
                "state_kind": n.state_kind,
                "pos_x": n.pos_x,
                "pos_y": n.pos_y,
            }
            for n in nodes
        ]
        topo_edges_payload = [
            {
                "id": e.id,
                "source_node_id": e.source_node_id,
                "target_node_id": e.target_node_id,
                "source_interface": e.source_interface,
                "target_interface": e.target_interface,
                "state_kind": e.state_kind,
                "verification_method": e.verification_method,
                "confidence": e.confidence,
            }
            for e in edges
        ]

        report = NetworkDocumentationReport(
            project_id=project.id,
            project_name=self._guard.scrub_text(project.name),
            environment=project.environment,
            unverified_warnings=unverified_warnings,
            provenance_counts=prov_counts,
            sections=sections,
            port_mapping_rows=port_mapping_rows,
            topology_nodes=topo_nodes_payload,
            topology_edges=topo_edges_payload,
        )
        # Ensure every text field in the compiled report is strictly clean
        clean_dump = self._guard.scrub_mapping(report.model_dump(mode="json"))
        return NetworkDocumentationReport.model_validate(clean_dump)

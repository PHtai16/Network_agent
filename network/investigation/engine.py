"""Adaptive evidence-driven root-cause investigation engine."""

from __future__ import annotations

import json
import uuid
from collections import deque
from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError
from database.models.entities import DeviceModel, InvestigationHypothesisModel, ProjectModel
from database.session import session_scope

if TYPE_CHECKING:
    from ai.knowledge.service import KnowledgeService
    from ai.knowledge.vendor_docs import VendorDocLoader


class HypothesisStatus(StrEnum):
    """Lifecycle states matching SQLite investigation_hypotheses constraint."""

    OPEN = "open"
    CONFIRMED = "confirmed"
    ELIMINATED = "eliminated"
    INCONCLUSIVE = "inconclusive"


class InvestigationRequest(BaseModel):
    """Validated request launching an adaptive investigation session."""

    project_id: str
    symptom: str = Field(min_length=3, max_length=500)
    seed_device_ids: list[str] = Field(default_factory=list)
    skill_run_id: str | None = None
    max_steps: int = Field(default=12, ge=1, le=50)
    stop_on_confirmed_root_cause: bool = True


class InvestigationProbeResult(BaseModel):
    """Structured observation returned from executing one diagnostic probe node."""

    probe_id: str
    device_id: str | None = None
    healthy: bool
    evidence: str
    root_cause_confirmed: bool = False
    confirmed_cause_title: str | None = None
    next_probes: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)


class HypothesisRecord(BaseModel):
    """Persistent evidence-backed investigation hypothesis."""

    id: str
    project_id: str
    title: str
    status: HypothesisStatus
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)


class InvestigationReport(BaseModel):
    """Final adaptive investigation report separating proven vs unverified claims."""

    project_id: str
    symptom: str
    steps_executed: int
    stopped_reason: str
    executed_probes: list[str] = Field(default_factory=list)
    skipped_redundant_probes: list[str] = Field(default_factory=list)
    verified_root_causes: list[HypothesisRecord] = Field(default_factory=list)
    unverified_hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    eliminated_hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    observations: list[InvestigationProbeResult] = Field(default_factory=list)
    knowledge_hints: list[str] = Field(default_factory=list)
    vendor_doc_references: list[str] = Field(default_factory=list)


ProbeRunner = Callable[[str, InvestigationRequest], InvestigationProbeResult]


class _ProbeNodeSpec(BaseModel):
    probe_id: str
    hypothesis_title: str
    on_healthy_next: list[str] = Field(default_factory=list)
    on_unhealthy_next: list[str] = Field(default_factory=list)
    prune_when_healthy: list[str] = Field(default_factory=list)


_DEFAULT_PROBE_GRAPH: dict[str, _ProbeNodeSpec] = {
    "l1_l2_access_link": _ProbeNodeSpec(
        probe_id="l1_l2_access_link",
        hypothesis_title="L1/L2 access port or VLAN trunk failure",
        on_healthy_next=["dhcp_arp_gateway"],
        on_unhealthy_next=["vlan_trunk_verification"],
        prune_when_healthy=["vlan_trunk_verification"],
    ),
    "vlan_trunk_verification": _ProbeNodeSpec(
        probe_id="vlan_trunk_verification",
        hypothesis_title="VLAN assignment or trunk allowed list mismatch",
        on_healthy_next=[],
        on_unhealthy_next=[],
    ),
    "dhcp_arp_gateway": _ProbeNodeSpec(
        probe_id="dhcp_arp_gateway",
        hypothesis_title="Missing DHCP lease or unreachable default gateway ARP",
        on_healthy_next=["l3_routing_default_route"],
        on_unhealthy_next=[],
    ),
    "l3_routing_default_route": _ProbeNodeSpec(
        probe_id="l3_routing_default_route",
        hypothesis_title="Missing or blackholed L3 default route / WAN gateway",
        on_healthy_next=["nat_firewall_egress"],
        on_unhealthy_next=["wan_pppoe_session"],
    ),
    "wan_pppoe_session": _ProbeNodeSpec(
        probe_id="wan_pppoe_session",
        hypothesis_title="WAN / PPPoE session down or ISP authentication failure",
        on_healthy_next=["dns_resolution_check"],
        on_unhealthy_next=[],
    ),
    "nat_firewall_egress": _ProbeNodeSpec(
        probe_id="nat_firewall_egress",
        hypothesis_title="Firewall egress policy block or missing source NAT masquerade",
        on_healthy_next=["dns_resolution_check"],
        on_unhealthy_next=[],
    ),
    "dns_resolution_check": _ProbeNodeSpec(
        probe_id="dns_resolution_check",
        hypothesis_title="Upstream DNS resolution failure despite L3 connectivity",
        on_healthy_next=[],
        on_unhealthy_next=[],
    ),
}


class AdaptiveInvestigationEngine:
    """Executes evidence-driven branching diagnostics with anti-loop and pruning guards."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        probe_graph: dict[str, _ProbeNodeSpec] | None = None,
        knowledge_service: KnowledgeService | None = None,
        vendor_docs: VendorDocLoader | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._graph = probe_graph or _DEFAULT_PROBE_GRAPH
        self._knowledge = knowledge_service
        self._vendor_docs = vendor_docs

    def run_investigation(
        self,
        request: InvestigationRequest,
        *,
        probe_runner: ProbeRunner,
    ) -> InvestigationReport:
        """Execute adaptive evidence loop and persist verified/eliminated/inconclusive findings."""
        matched_vendor: str | None = None
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, request.project_id) is None:
                raise NotFoundError(f"Project not found: {request.project_id}")
            if request.seed_device_ids:
                first_dev = db.get(DeviceModel, request.seed_device_ids[0])
                if first_dev is not None and first_dev.project_id == request.project_id:
                    matched_vendor = first_dev.vendor.strip().lower()

        initial_probe = self._select_initial_probe(request.symptom)
        queue: deque[str] = deque([initial_probe])
        executed: set[str] = set()
        pruned: set[str] = set()
        executed_order: list[str] = []
        skipped_redundant: list[str] = []
        observations: list[InvestigationProbeResult] = []
        hypotheses_to_persist: list[tuple[str, HypothesisStatus, float, list[str]]] = []
        stopped_reason = "queue_exhausted"

        while queue:
            if len(executed_order) >= request.max_steps:
                stopped_reason = "max_steps_reached"
                break
            probe_id = queue.popleft()
            if probe_id in executed:
                continue
            if probe_id in pruned:
                skipped_redundant.append(probe_id)
                continue

            spec = self._graph.get(probe_id)
            if spec is None:
                continue

            executed.add(probe_id)
            executed_order.append(probe_id)
            result = probe_runner(probe_id, request)
            observations.append(result)

            if result.root_cause_confirmed:
                title = result.confirmed_cause_title or spec.hypothesis_title
                hypotheses_to_persist.append(
                    (title, HypothesisStatus.CONFIRMED, 0.95, [result.evidence])
                )
                if request.stop_on_confirmed_root_cause:
                    # Any queued but unexecuted probes become skipped rather than speculative causes
                    for remaining in queue:
                        if remaining not in executed:
                            skipped_redundant.append(remaining)
                    stopped_reason = "root_cause_confirmed"
                    break
            elif result.healthy:
                hypotheses_to_persist.append(
                    (spec.hypothesis_title, HypothesisStatus.ELIMINATED, 0.9, [result.evidence])
                )
                for redundant_id in spec.prune_when_healthy:
                    pruned.add(redundant_id)
                next_ids = result.next_probes or spec.on_healthy_next
                for nxt in next_ids:
                    if nxt not in executed and nxt not in pruned:
                        queue.append(nxt)
            else:
                hypotheses_to_persist.append(
                    (
                        result.confirmed_cause_title or spec.hypothesis_title,
                        HypothesisStatus.INCONCLUSIVE,
                        0.45,
                        [result.evidence],
                    )
                )
                next_ids = result.next_probes or spec.on_unhealthy_next
                for nxt in next_ids:
                    if nxt not in executed and nxt not in pruned:
                        queue.append(nxt)

        # If max_steps cut off pending probes, record any queued ones as inconclusive
        if stopped_reason == "max_steps_reached":
            while queue:
                pending_id = queue.popleft()
                if pending_id not in executed and (pending_spec := self._graph.get(pending_id)):
                    hypotheses_to_persist.append(
                        (
                            pending_spec.hypothesis_title,
                            HypothesisStatus.INCONCLUSIVE,
                            0.2,
                            ["Deferred when max_steps cap reached; requires further evidence."],
                        )
                    )

        persisted = self._save_hypotheses(
            project_id=request.project_id,
            skill_run_id=request.skill_run_id,
            items=hypotheses_to_persist,
        )
        verified = [h for h in persisted if h.status == HypothesisStatus.CONFIRMED]
        unverified = [
            h
            for h in persisted
            if h.status in {HypothesisStatus.OPEN, HypothesisStatus.INCONCLUSIVE}
        ]
        eliminated = [h for h in persisted if h.status == HypothesisStatus.ELIMINATED]

        hints: list[str] = []
        if self._knowledge is not None:
            verified_items = self._knowledge.retrieve_verified(
                skill_id="incident-investigation",
                limit=5,
            )
            hints = [f"[{item.vendor}/{item.model}] {item.content}" for item in verified_items]

        doc_refs: list[str] = []
        if self._vendor_docs is not None:
            from ai.knowledge.vendor_docs import detect_vendors_in_text

            if not matched_vendor or matched_vendor in {"unknown", ""}:
                detected = detect_vendors_in_text(request.symptom)
                matched_vendor = detected[0] if detected else None
            doc_hits = self._vendor_docs.search_topics(
                vendor=matched_vendor,
                query=request.symptom,
                skill_id="incident-investigation",
                limit=4,
            )
            if not doc_hits and matched_vendor:
                doc_hits = self._vendor_docs.search_topics(
                    vendor=matched_vendor,
                    skill_id="incident-investigation",
                    limit=3,
                )
            doc_refs = [
                (
                    f"[DOC:{hit.vendor}:{hit.topic_id}] ({hit.os_family}) "
                    f"{hit.title} | Verify: {'; '.join(hit.verification_commands[:3])} "
                    "[OFFICIAL_VENDOR_DOC | NOT_HARDWARE_VERIFIED]"
                )
                for hit in doc_hits
            ]

        return InvestigationReport(
            project_id=request.project_id,
            symptom=request.symptom,
            steps_executed=len(executed_order),
            stopped_reason=stopped_reason,
            executed_probes=executed_order,
            skipped_redundant_probes=skipped_redundant,
            verified_root_causes=verified,
            unverified_hypotheses=unverified,
            eliminated_hypotheses=eliminated,
            observations=observations,
            knowledge_hints=hints,
            vendor_doc_references=doc_refs,
        )

    def list_hypotheses(self, project_id: str) -> list[HypothesisRecord]:
        """List persisted investigation hypotheses for a project."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(InvestigationHypothesisModel)
                .where(InvestigationHypothesisModel.project_id == project_id)
                .order_by(InvestigationHypothesisModel.updated_at.desc())
            ).all()
            return [
                HypothesisRecord(
                    id=r.id,
                    project_id=r.project_id,
                    title=r.title,
                    status=HypothesisStatus(r.status),
                    confidence=r.confidence,
                    evidence=json.loads(r.evidence_json),
                )
                for r in rows
            ]

    def _save_hypotheses(
        self,
        *,
        project_id: str,
        skill_run_id: str | None,
        items: list[tuple[str, HypothesisStatus, float, list[str]]],
    ) -> list[HypothesisRecord]:
        saved: list[HypothesisRecord] = []
        with session_scope(self._session_factory) as db:
            for title, status, confidence, evidence in items:
                row = InvestigationHypothesisModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    skill_run_id=skill_run_id,
                    title=title,
                    status=status.value,
                    confidence=confidence,
                    evidence_json=json.dumps(evidence),
                )
                db.add(row)
                saved.append(
                    HypothesisRecord(
                        id=row.id,
                        project_id=row.project_id,
                        title=row.title,
                        status=status,
                        confidence=confidence,
                        evidence=evidence,
                    )
                )
        return saved

    @staticmethod
    def _select_initial_probe(symptom: str) -> str:
        lower = symptom.lower()
        if "dns" in lower:
            return "dns_resolution_check"
        if "pppoe" in lower or "wan" in lower or "nat" in lower:
            return "l3_routing_default_route"
        if "vlan" in lower or "trunk" in lower or "link" in lower:
            return "l1_l2_access_link"
        return "l1_l2_access_link"

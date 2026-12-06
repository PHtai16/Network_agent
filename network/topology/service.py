"""Structured Physical/Logical Topology and Port Mapping Engine."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError, ValidationError
from database.models.entities import ProjectModel, TopologyEdgeModel, TopologyNodeModel
from database.session import session_scope


class TopologyNodeView(BaseModel):
    """React-Flow compatible structured topology node."""

    id: str
    project_id: str
    device_id: str | None = None
    label: str
    topology_layer: str
    state_kind: str
    pos_x: float
    pos_y: float


class TopologyEdgeView(BaseModel):
    """Structured topology edge preserving verification provenance."""

    id: str
    project_id: str
    source_node_id: str
    target_node_id: str
    source_interface: str
    target_interface: str
    state_kind: str
    verification_method: str
    confidence: float


class PortMappingEntry(BaseModel):
    """Complete Port Mapping record distinguishing verified vs planned links."""

    device_a: str
    interface_a: str
    device_b: str
    interface_b: str
    vlan: str = "-"
    link_status: str
    neighbor_evidence: str
    verification_method: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    confidence: float = Field(ge=0.0, le=1.0)


class TopologyGraphView(BaseModel):
    """Complete project topology snapshot plus tabular Port Mapping."""

    project_id: str
    nodes: list[TopologyNodeView] = Field(default_factory=list)
    edges: list[TopologyEdgeView] = Field(default_factory=list)
    port_mappings: list[PortMappingEntry] = Field(default_factory=list)


class TopologyService:
    """Manages Physical/Logical views and strict Expected/Discovered/Verified separation."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get_graph(
        self,
        project_id: str,
        *,
        topology_layer: str | None = None,
        state_kind: str | None = None,
    ) -> TopologyGraphView:
        """Fetch structured topology graph and Port Mapping strictly for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            node_stmt = select(TopologyNodeModel).where(TopologyNodeModel.project_id == project_id)
            if topology_layer:
                node_stmt = node_stmt.where(TopologyNodeModel.topology_layer == topology_layer)
            if state_kind:
                node_stmt = node_stmt.where(TopologyNodeModel.state_kind == state_kind)
            node_rows = db.scalars(node_stmt).all()
            node_ids = {row.id for row in node_rows}
            node_labels = {row.id: row.label for row in node_rows}

            edge_stmt = select(TopologyEdgeModel).where(TopologyEdgeModel.project_id == project_id)
            if state_kind:
                edge_stmt = edge_stmt.where(TopologyEdgeModel.state_kind == state_kind)
            edge_rows = [
                row
                for row in db.scalars(edge_stmt).all()
                if row.source_node_id in node_ids and row.target_node_id in node_ids
            ]

            nodes = [
                TopologyNodeView(
                    id=r.id,
                    project_id=r.project_id,
                    device_id=r.device_id,
                    label=r.label,
                    topology_layer=r.topology_layer,
                    state_kind=r.state_kind,
                    pos_x=r.pos_x,
                    pos_y=r.pos_y,
                )
                for r in node_rows
            ]
            edges = [
                TopologyEdgeView(
                    id=e.id,
                    project_id=e.project_id,
                    source_node_id=e.source_node_id,
                    target_node_id=e.target_node_id,
                    source_interface=e.source_interface,
                    target_interface=e.target_interface,
                    state_kind=e.state_kind,
                    verification_method=e.verification_method,
                    confidence=e.confidence,
                )
                for e in edge_rows
            ]
            mappings = [
                PortMappingEntry(
                    device_a=node_labels.get(e.source_node_id, e.source_node_id),
                    interface_a=e.source_interface,
                    device_b=node_labels.get(e.target_node_id, e.target_node_id),
                    interface_b=e.target_interface,
                    vlan=str(json.loads(e.evidence_json).get("vlan", "-")),
                    link_status=(
                        "verified"
                        if e.state_kind == "verified"
                        else (
                            "discovered"
                            if e.state_kind == "discovered"
                            else "planned_unverified"
                        )
                    ),
                    neighbor_evidence=e.evidence_json,
                    verification_method=(
                        e.verification_method if e.state_kind != "expected" else "none"
                    ),
                    confidence=e.confidence if e.state_kind != "expected" else 0.0,
                )
                for e in edge_rows
            ]
            return TopologyGraphView(
                project_id=project_id,
                nodes=nodes,
                edges=edges,
                port_mappings=mappings,
            )

    def update_node_position(
        self,
        *,
        project_id: str,
        node_id: str,
        pos_x: float,
        pos_y: float,
    ) -> TopologyNodeView:
        """Persist GUI node coordinates without changing verification status."""
        with session_scope(self._session_factory) as db:
            node = db.get(TopologyNodeModel, node_id)
            if node is None or node.project_id != project_id:
                raise NotFoundError(f"Topology node '{node_id}' not found in '{project_id}'")
            node.pos_x = pos_x
            node.pos_y = pos_y
            db.flush()
            return TopologyNodeView(
                id=node.id,
                project_id=node.project_id,
                device_id=node.device_id,
                label=node.label,
                topology_layer=node.topology_layer,
                state_kind=node.state_kind,
                pos_x=node.pos_x,
                pos_y=node.pos_y,
            )

    def promote_verified_link(
        self,
        *,
        project_id: str,
        edge_id: str,
        verification_method: str,
        confidence: float = 1.0,
    ) -> TopologyEdgeView:
        """Promote a link to VERIFIED strictly after empirical neighbor/validation evidence."""
        blocked_methods = {"none", "planned_design", "speculative"}
        if not verification_method or verification_method in blocked_methods:
            raise ValidationError(
                "Speculative or planned links cannot be promoted to 'verified' without evidence"
            )
        with session_scope(self._session_factory) as db:
            edge = db.get(TopologyEdgeModel, edge_id)
            if edge is None or edge.project_id != project_id:
                raise NotFoundError(f"Topology edge '{edge_id}' not found in '{project_id}'")
            if edge.state_kind == "expected":
                raise ValidationError(
                    "Expected design link must first be discovered/verified on target devices"
                )
            edge.state_kind = "verified"
            edge.verification_method = verification_method
            edge.confidence = min(max(confidence, 0.0), 1.0)
            db.flush()
            return TopologyEdgeView(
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

    def add_expected_edge(
        self,
        *,
        project_id: str,
        source_node_id: str,
        target_node_id: str,
        source_interface: str,
        target_interface: str,
    ) -> TopologyEdgeView:
        """Create a planned expected link between two topology nodes (never labeled verified)."""
        with session_scope(self._session_factory) as db:
            src = db.get(TopologyNodeModel, source_node_id)
            dst = db.get(TopologyNodeModel, target_node_id)
            if (
                src is None
                or dst is None
                or src.project_id != project_id
                or dst.project_id != project_id
            ):
                raise NotFoundError("Source or target topology node missing from project")
            edge = TopologyEdgeModel(
                id=str(uuid.uuid4()),
                project_id=project_id,
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                source_interface=source_interface,
                target_interface=target_interface,
                state_kind="expected",
                verification_method="none",
                evidence_json=json.dumps({"planned": True}),
                confidence=0.0,
            )
            db.add(edge)
            db.flush()
            return TopologyEdgeView(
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

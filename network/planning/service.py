"""Network Planning Application Service persisting Expected Blueprint, IPAM & Topology."""

from __future__ import annotations

import json
import uuid

from sqlalchemy import delete
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError, ValidationError
from database.models.entities import (
    IpAllocationModel,
    ProjectModel,
    TopologyEdgeModel,
    TopologyNodeModel,
    VlanModel,
)
from database.session import session_scope
from network.planning.ipam import IpamPlanner
from network.planning.models import (
    NetworkBlueprint,
    NetworkPlanRequest,
    NormalizedPolicyRule,
    StaticIpAssignment,
    VlanPlanSpec,
)
from security.audit.audit_logger import AuditLogService
from security.credentials.vault import CredentialVaultService


class NetworkPlanningService:
    """Produces deterministic Expected Blueprints and persists IPAM + Expected Topology."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        vault_service: CredentialVaultService | None = None,
        audit_service: AuditLogService | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._vault = vault_service
        self._audit = audit_service
        self._ipam = IpamPlanner()

    def build_blueprint(self, request: NetworkPlanRequest) -> NetworkBlueprint:
        """Compile Expected NetworkBlueprint, verify Vault WAN ref, and persist to SQLite."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, request.project_id) is None:
                raise NotFoundError(f"Project not found: {request.project_id}")

        if request.wan_pppoe is not None and self._vault is not None:
            if not self._vault.exists(request.wan_pppoe.credential_vault_key or ""):
                raise ValidationError(
                    f"WAN PPPoE credential '{request.wan_pppoe.credential_vault_key}' "
                    "does not exist in Credential Vault"
                )

        vlans = list(request.vlans)
        policies = list(request.policies)

        if request.camera_nvr_profile and request.camera_nvr_profile.enabled:
            cam_prof = request.camera_nvr_profile
            existing_vids = {v.vlan_id for v in vlans}
            if cam_prof.camera_vlan_id not in existing_vids:
                vlans.append(
                    VlanPlanSpec(
                        vlan_id=cam_prof.camera_vlan_id,
                        name="CAMERA",
                        purpose="IP Cameras / PoE Surveillance",
                        cidr=cam_prof.camera_cidr,
                        enable_dhcp=(cam_prof.camera_addressing_mode == "dhcp"),
                    )
                )
            if cam_prof.nvr_vlan_id not in existing_vids:
                vlans.append(
                    VlanPlanSpec(
                        vlan_id=cam_prof.nvr_vlan_id,
                        name="NVR",
                        purpose="Network Video Recorder Storage",
                        cidr=cam_prof.nvr_cidr,
                        enable_dhcp=False,
                        static_assignments=[
                            StaticIpAssignment(
                                hostname="NVR-PRIMARY",
                                ip_address=cam_prof.nvr_static_ip,
                                vlan_id=cam_prof.nvr_vlan_id,
                                role="server",
                            )
                        ],
                    )
                )
            policies.append(
                NormalizedPolicyRule(
                    name="ALLOW_CAMERA_TO_NVR",
                    source=f"VLAN_{cam_prof.camera_vlan_id}",
                    destination=cam_prof.nvr_static_ip,
                    service="TCP/554,8000",
                    action="allow",
                    direction="forward",
                    priority=50,
                    verification_test="camera_to_nvr_rtsp_tcp_554",
                )
            )
            policies.append(
                NormalizedPolicyRule(
                    name="ISOLATE_CAMERA_FROM_UNTRUSTED_MGMT",
                    source=f"VLAN_{cam_prof.camera_vlan_id}",
                    destination="MGMT_NET",
                    service="any",
                    action="deny",
                    direction="forward",
                    priority=60,
                    verification_test="camera_cannot_reach_mgmt",
                )
            )

        ip_plans, conflicts = self._ipam.plan_vlans(vlans, dns_servers=request.dns_servers)
        blueprint = NetworkBlueprint(
            project_id=request.project_id,
            vlans=vlans,
            ip_plans=ip_plans,
            devices=request.devices,
            routes=request.routes,
            nat_rules=request.nat_rules,
            policies=policies,
            dns_servers=request.dns_servers,
            management_cidr=request.management_cidr,
            wan_pppoe=request.wan_pppoe,
            camera_nvr_profile=request.camera_nvr_profile,
            conflicts=conflicts,
        )
        self._persist_blueprint(blueprint)
        if self._audit is not None:
            self._audit.record(
                actor="planning_service",
                action="planning.blueprint_created",
                resource_type="project",
                resource_id=request.project_id,
                outcome="success",
                project_id=request.project_id,
                details={
                    "vlan_count": str(len(vlans)),
                    "conflict_count": str(len(conflicts)),
                },
            )
        return blueprint

    def _persist_blueprint(self, blueprint: NetworkBlueprint) -> None:
        with session_scope(self._session_factory) as db:
            # Refresh expected IP allocations & expected topology rows for idempotent re-planning
            db.execute(
                delete(IpAllocationModel).where(
                    IpAllocationModel.project_id == blueprint.project_id
                )
            )
            db.execute(
                delete(VlanModel).where(
                    VlanModel.project_id == blueprint.project_id,
                    VlanModel.purpose != "discovered",
                )
            )
            db.execute(
                delete(TopologyEdgeModel).where(
                    TopologyEdgeModel.project_id == blueprint.project_id,
                    TopologyEdgeModel.state_kind == "expected",
                )
            )
            db.execute(
                delete(TopologyNodeModel).where(
                    TopologyNodeModel.project_id == blueprint.project_id,
                    TopologyNodeModel.state_kind == "expected",
                )
            )
            db.flush()

            vlan_id_to_pk: dict[int, str] = {}
            for vlan in blueprint.vlans:
                pk = str(uuid.uuid4())
                db.add(
                    VlanModel(
                        id=pk,
                        project_id=blueprint.project_id,
                        vlan_id=vlan.vlan_id,
                        name=vlan.name,
                        purpose=vlan.purpose or "planned",
                    )
                )
                vlan_id_to_pk[vlan.vlan_id] = pk
            db.flush()

            for entry in blueprint.ip_plans:
                vlan_ref = vlan_id_to_pk.get(entry.vlan_id) if entry.vlan_id is not None else None
                db.add(
                    IpAllocationModel(
                        id=str(uuid.uuid4()),
                        project_id=blueprint.project_id,
                        vlan_ref_id=vlan_ref,
                        cidr=entry.cidr,
                        gateway_ip=entry.gateway_ip,
                        allocation_type="subnet",
                        description=f"Subnet for VLAN {entry.vlan_id}",
                    )
                )
                if entry.dhcp_pool is not None:
                    db.add(
                        IpAllocationModel(
                            id=str(uuid.uuid4()),
                            project_id=blueprint.project_id,
                            vlan_ref_id=vlan_ref,
                            cidr=f"{entry.dhcp_pool.start_ip}-{entry.dhcp_pool.end_ip}",
                            gateway_ip=entry.dhcp_pool.gateway_ip,
                            allocation_type="dhcp_pool",
                            description=f"DHCP Pool VLAN {entry.vlan_id}",
                        )
                    )
                for static in entry.static_assignments:
                    db.add(
                        IpAllocationModel(
                            id=str(uuid.uuid4()),
                            project_id=blueprint.project_id,
                            vlan_ref_id=vlan_ref,
                            cidr=f"{static.ip_address}/32",
                            gateway_ip=entry.gateway_ip,
                            allocation_type="static",
                            description=f"{static.hostname} ({static.role})",
                        )
                    )

            host_to_node_id: dict[str, str] = {}
            for idx, dev in enumerate(blueprint.devices):
                node_id = str(uuid.uuid4())
                host_to_node_id[dev.hostname] = node_id
                db.add(
                    TopologyNodeModel(
                        id=node_id,
                        project_id=blueprint.project_id,
                        device_id=None,
                        label=dev.hostname,
                        topology_layer="physical",
                        state_kind="expected",
                        pos_x=float(120 + (idx % 4) * 220),
                        pos_y=float(80 + (idx // 4) * 160),
                    )
                )
            db.flush()

            for dev in blueprint.devices:
                src_node = host_to_node_id.get(dev.hostname)
                for local_intf, remote_host, remote_intf in dev.uplinks:
                    dst_node = host_to_node_id.get(remote_host)
                    if src_node and dst_node:
                        db.add(
                            TopologyEdgeModel(
                                id=str(uuid.uuid4()),
                                project_id=blueprint.project_id,
                                source_node_id=src_node,
                                target_node_id=dst_node,
                                source_interface=local_intf,
                                target_interface=remote_intf,
                                state_kind="expected",
                                verification_method="planned_design",
                                evidence_json=json.dumps({"planned": True}),
                                confidence=0.0,
                            )
                        )

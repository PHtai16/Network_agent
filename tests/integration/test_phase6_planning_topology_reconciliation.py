"""Phase 6 tests: IPAM, Planning, Camera/NVR Profile, WAN PPPoE, Topology & Reconciliation."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ValidationError
from database.models.entities import VlanModel
from database.session import session_scope
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.planning.ipam import IpamPlanner
from network.planning.models import (
    CameraNvrProfileSpec,
    DeviceRole,
    DeviceRolePlan,
    NetworkPlanRequest,
    RoutingPlanEntry,
    StaticIpAssignment,
    VlanPlanSpec,
    WanPppoePlan,
)
from network.reconciliation.engine import DriftResolutionStatus
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend


def test_ipam_calculates_pools_and_detects_conflicts_and_wan_pppoe_rules(
    tmp_runtime_settings: NEASettings,
) -> None:
    planner = IpamPlanner()
    entries, conflicts = planner.plan_vlans(
        [
            VlanPlanSpec(
                vlan_id=10,
                name="MGMT",
                cidr="10.10.10.0/24",
                static_assignments=[
                    StaticIpAssignment(
                        hostname="CORE-SW1", ip_address="10.10.10.2", vlan_id=10, role="core"
                    )
                ],
            ),
            VlanPlanSpec(
                vlan_id=11,
                name="DUP_OVERLAP",
                cidr="10.10.10.128/25",
                enable_dhcp=False,
                static_assignments=[
                    StaticIpAssignment(
                        hostname="BAD-HOST", ip_address="10.10.99.5", vlan_id=11, role="server"
                    ),
                    StaticIpAssignment(
                        hostname="GW-DUP", ip_address="10.10.10.129", vlan_id=11, role="router"
                    ),
                ],
            ),
        ],
        dns_servers=["1.1.1.1"],
    )
    assert entries[0].gateway_ip == "10.10.10.1"
    assert entries[0].dhcp_pool is not None
    conflict_codes = {c.code for c in conflicts}
    assert "SUBNET_OVERLAP" in conflict_codes
    assert "STATIC_IP_OUTSIDE_SUBNET" in conflict_codes
    assert "DUPLICATE_IP_ALLOCATION" in conflict_codes

    # WAN PPPoE must never guess ISP VLAN or Vault reference
    try:
        WanPppoePlan(wan_interface="ether1", isp_vlan_id=None, credential_vault_key="wan-pppoe")
        raise AssertionError("Expected ValueError for missing isp_vlan_id")
    except ValueError:
        pass
    try:
        WanPppoePlan(wan_interface="ether1", isp_vlan_id=35, credential_vault_key=None)
        raise AssertionError("Expected ValueError for missing credential_vault_key")
    except ValueError:
        pass

    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase6 Blueprint Lab", environment="lab")
        )
        # Missing vault secret in store -> ValidationError
        try:
            container.planning_service.build_blueprint(
                NetworkPlanRequest(
                    project_id=proj.id,
                    vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.60.10.0/24")],
                    wan_pppoe=WanPppoePlan(
                        wan_interface="ether1",
                        isp_vlan_id=35,
                        credential_vault_key="missing-isp-cred",
                    ),
                )
            )
            raise AssertionError("Expected ValidationError for absent vault key")
        except ValidationError:
            pass

        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="isp-pppoe-cred",
                scope="wan",
                secret_value=SecretStr("IspSecret#35"),
                username_hint="ftth_user01",
            )
        )
        # Inject one discovered VLAN to verify idempotent re-plan preserves discovered rows
        with session_scope(container.session_factory) as db:
            db.add(
                VlanModel(
                    id=str(uuid.uuid4()),
                    project_id=proj.id,
                    vlan_id=99,
                    name="DISCOVERED_LEGACY",
                    purpose="discovered",
                )
            )

        plan_req = NetworkPlanRequest(
            project_id=proj.id,
            vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.60.10.0/24")],
            devices=[
                DeviceRolePlan(
                    hostname="CORE-SW1",
                    vendor="cisco",
                    model="C9300-48P",
                    role=DeviceRole.CORE,
                    management_ip="10.60.10.2",
                    uplinks=[("Gi1/0/48", "GW-EDGE", "ether1")],
                ),
                DeviceRolePlan(
                    hostname="GW-EDGE",
                    vendor="mikrotik",
                    model="RB5009UG+S+",
                    role=DeviceRole.ROUTER,
                    management_ip="10.60.10.1",
                ),
            ],
            routes=[RoutingPlanEntry(prefix="0.0.0.0/0", next_hop="10.60.10.1", protocol="static")],
            camera_nvr_profile=CameraNvrProfileSpec(
                camera_vlan_id=20,
                camera_cidr="10.60.20.0/24",
                nvr_vlan_id=21,
                nvr_cidr="10.60.21.0/24",
                nvr_static_ip="10.60.21.10",
            ),
            wan_pppoe=WanPppoePlan(
                wan_interface="ether1",
                isp_vlan_id=35,
                credential_vault_key="isp-pppoe-cred",
            ),
        )
        bp = container.planning_service.build_blueprint(plan_req)
        bp2 = container.planning_service.build_blueprint(plan_req)
        assert len(bp.vlans) == 3  # 10, 20 (CAMERA), 21 (NVR)
        assert any(p.name == "ALLOW_CAMERA_TO_NVR" for p in bp.policies)
        assert bp2.conflicts == []
        with session_scope(container.session_factory) as db:
            all_vlans = db.scalars(
                select(VlanModel).where(VlanModel.project_id == proj.id)
            ).all()
            assert len(all_vlans) == 4  # 3 planned + 1 preserved discovered
    finally:
        container.shutdown()


def test_topology_separation_reconciliation_drifts_and_api(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase6 Reconcile Lab", environment="lab")
        )
        # Register discovered devices with mismatches vs blueprint:
        # CORE-SW1 has model C9200 vs C9300, different uplink port, and no VLAN 20
        # GW-EDGE lacks management_ip -> BLOCKED drift
        core_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                model="C9200-24P",
                os_version="17.6.1",
                management_ip="10.61.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        gw_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="GW-EDGE",
                vendor="mikrotik",
                model="RB5009UG+S+",
                management_ip=None,
                discovery_state=DiscoveryState.DISCOVERED,
            ),
        )
        disc_edge = container.inventory_service.record_discovered_link(
            project_id=proj.id,
            source_device_id=core_dev.id,
            target_device_id=gw_dev.id,
            source_interface="Gi1/0/47",
            target_interface="ether2",
            verification_method="CDP",
            evidence={"vlan": 10},
        )
        with session_scope(container.session_factory) as db:
            db.add(
                VlanModel(
                    id=str(uuid.uuid4()),
                    project_id=proj.id,
                    vlan_id=10,
                    name="MGMT",
                    purpose="discovered",
                )
            )

        with TestClient(create_app(container=container)) as client:
            plan_resp = client.post(
                f"/api/v1/projects/{proj.id}/planning/blueprint",
                json={
                    "project_id": proj.id,
                    "vlans": [
                        {"vlan_id": 10, "name": "MGMT", "cidr": "10.61.10.0/24"},
                        {"vlan_id": 20, "name": "CAMERA", "cidr": "10.61.20.0/24"},
                    ],
                    "devices": [
                        {
                            "hostname": "CORE-SW1",
                            "vendor": "cisco",
                            "model": "C9300-48P",
                            "os_version": "17.9.4",
                            "role": "core",
                            "management_ip": "10.61.0.10",
                            "uplinks": [["Gi1/0/48", "GW-EDGE", "ether1"]],
                        },
                        {
                            "hostname": "GW-EDGE",
                            "vendor": "mikrotik",
                            "model": "RB5009UG+S+",
                            "role": "router",
                        },
                        {
                            "hostname": "ACCESS-SW2",
                            "vendor": "cisco",
                            "role": "access",
                        },
                    ],
                },
            )
            assert plan_resp.status_code == 200
            blueprint = plan_resp.json()

            topo_resp = client.get(f"/api/v1/projects/{proj.id}/topology")
            assert topo_resp.status_code == 200
            topo_data = topo_resp.json()
            expected_edges = [e for e in topo_data["edges"] if e["state_kind"] == "expected"]
            assert expected_edges
            # Expected/planned link must never be labeled verified without live verification
            try:
                container.topology_service.promote_verified_link(
                    project_id=proj.id,
                    edge_id=expected_edges[0]["id"],
                    verification_method="LLDP",
                )
                raise AssertionError("Expected ValidationError promoting expected edge")
            except ValidationError:
                pass

            # Promoting discovered link with empirical method succeeds
            promoted = container.topology_service.promote_verified_link(
                project_id=proj.id,
                edge_id=disc_edge.id,
                verification_method="CDP",
            )
            assert promoted.state_kind == "verified"

            first_node = topo_data["nodes"][0]
            pos_resp = client.patch(
                f"/api/v1/projects/{proj.id}/topology/nodes/{first_node['id']}",
                json={"pos_x": 420.5, "pos_y": 190.0},
            )
            assert pos_resp.status_code == 200
            assert pos_resp.json()["pos_x"] == 420.5

            rec_resp = client.post(
                f"/api/v1/projects/{proj.id}/reconciliation/run",
                json=blueprint,
            )
            assert rec_resp.status_code == 200
            rec_data = rec_resp.json()
            drift_types = {d["drift_type"] for d in rec_data["drifts"]}
            assert "MISSING_EXPECTED_DEVICE" in drift_types
            assert "MISSING_MANAGEMENT_IP" in drift_types
            assert "MODEL_MISMATCH" in drift_types
            assert "FIRMWARE_MISMATCH" in drift_types
            assert "UPLINK_PORT_MISMATCH" in drift_types
            assert "MISSING_VLAN_ON_NETWORK" in drift_types
            assert rec_data["ready_for_configuration"] is False

            # Resolve all drifts as accepted_update -> ready_for_configuration turns True
            for drift in rec_data["drifts"]:
                patch_drift = client.patch(
                    f"/api/v1/projects/{proj.id}/reconciliation/drifts/{drift['id']}",
                    json={"resolution_status": DriftResolutionStatus.ACCEPTED_UPDATE.value},
                )
                assert patch_drift.status_code == 200
            after_drifts = client.get(
                f"/api/v1/projects/{proj.id}/reconciliation/drifts"
            ).json()
            assert after_drifts["ready_for_configuration"] is True
    finally:
        container.shutdown()

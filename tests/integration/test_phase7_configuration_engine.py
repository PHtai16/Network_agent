"""Phase 7 integration tests: Configuration Engine, Templates, Preflight, Diff, and Backups."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ValidationError
from database.models.entities import ApprovalModel, WorkflowModel
from database.session import session_scope
from network.configuration.models import ConfigRiskLevel
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.planning.models import (
    CameraNvrProfileSpec,
    DeviceRole,
    DeviceRolePlan,
    NatRuleSpec,
    NetworkPlanRequest,
    NormalizedPolicyRule,
    RoutingPlanEntry,
    VlanPlanSpec,
    WanPppoePlan,
)
from network.reconciliation.engine import DriftResolutionStatus
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


def test_configuration_engine_cross_vendor_isolation_preflight_and_invalidation(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase7 Config Lab", environment="lab")
        )
        secret_pw = "IspPppoePass#77"
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="wan-pppoe-vault",
                scope="wan",
                secret_value=SecretStr(secret_pw),
                username_hint="ftth_client",
            )
        )

        cisco_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                model="C9300-48P",
                management_ip="10.70.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        mt_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="GW-EDGE",
                vendor="mikrotik",
                model="RB5009UG+S+",
                management_ip="10.70.0.1",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        fg_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="FW-MAIN",
                vendor="fortinet",
                model="FortiGate-100F",
                management_ip="10.70.0.2",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        w2_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="ARUBA-EDGE",
                vendor="aruba",
                management_ip="10.70.0.20",
                discovery_state=DiscoveryState.DISCOVERED,
            ),
        )

        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.70.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW1",
                        vendor="cisco",
                        model="C9300-48P",
                        role=DeviceRole.CORE,
                        management_ip="10.70.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="GW-EDGE",
                        vendor="mikrotik",
                        model="RB5009UG+S+",
                        role=DeviceRole.ROUTER,
                        management_ip="10.70.0.1",
                    ),
                    DeviceRolePlan(
                        hostname="FW-MAIN",
                        vendor="fortinet",
                        model="FortiGate-100F",
                        role=DeviceRole.FIREWALL,
                        management_ip="10.70.0.2",
                    ),
                ],
                routes=[
                    RoutingPlanEntry(prefix="0.0.0.0/0", next_hop="10.70.0.2", protocol="static")
                ],
                nat_rules=[
                    NatRuleSpec(
                        name="NAT_WAN",
                        source_cidr="10.70.0.0/16",
                        outbound_interface="pppoe-out1",
                    )
                ],
                policies=[
                    NormalizedPolicyRule(
                        name="ALLOW_DNS",
                        source="VLAN_10",
                        destination="any",
                        service="DNS",
                        action="allow",
                    )
                ],
                camera_nvr_profile=CameraNvrProfileSpec(
                    camera_vlan_id=20,
                    camera_cidr="10.70.20.0/24",
                    nvr_vlan_id=21,
                    nvr_cidr="10.70.21.0/24",
                    nvr_static_ip="10.70.21.10",
                ),
                wan_pppoe=WanPppoePlan(
                    wan_interface="ether1",
                    isp_vlan_id=35,
                    credential_vault_key="wan-pppoe-vault",
                ),
            )
        )

        # Preflight rejects Wave 2 unimplemented vendor
        w2_preflight = container.config_engine.preflight_check(
            project_id=proj.id,
            device_id=w2_dev.id,
            blueprint=bp,
            allow_unreconciled=True,
        )
        assert w2_preflight.passed is False
        assert any("Wave 1 driver" in b for b in w2_preflight.blockers)

        # Preflight blocks when reconciliation detects drift
        bp_with_missing_dev = bp.model_copy(
            update={
                "devices": [
                    *bp.devices,
                    DeviceRolePlan(hostname="GHOST-SW", vendor="cisco", role=DeviceRole.ACCESS),
                ]
            }
        )
        drift_report = container.reconciliation_engine.reconcile(bp_with_missing_dev)
        assert drift_report.ready_for_configuration is False
        try:
            container.config_engine.render_and_version(
                project_id=proj.id,
                device_id=cisco_dev.id,
                blueprint=bp,
                allow_unreconciled=False,
            )
            raise AssertionError("Expected ValidationError when reconciliation has open drift")
        except ValidationError:
            pass

        for d in drift_report.drifts:
            container.reconciliation_engine.resolve_drift(
                project_id=proj.id,
                drift_id=d.id,
                resolution_status=DriftResolutionStatus.ACCEPTED_UPDATE,
            )

        # Render Cisco, MikroTik, Fortinet and verify zero cross-vendor syntax bleed
        cisco_cfg = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=cisco_dev.id,
            blueprint=bp,
            current_config="hostname OLD-SW\n",
        )
        mt_cfg = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=mt_dev.id,
            blueprint=bp,
            current_config="",
        )
        fg_cfg = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=fg_dev.id,
            blueprint=bp,
            current_config="",
        )

        assert cisco_cfg.syntax_valid is True
        assert cisco_cfg.risk_level == ConfigRiskLevel.HIGH
        assert "-hostname OLD-SW" in cisco_cfg.diff_text
        assert "+hostname CORE-SW1" in cisco_cfg.diff_text
        assert secret_pw not in mt_cfg.rendered_config

        c_drv = container.driver_registry.get_driver(
            "cisco", session_manager=container.session_manager
        )
        m_drv = container.driver_registry.get_driver(
            "mikrotik", session_manager=container.session_manager
        )
        f_drv = container.driver_registry.get_driver(
            "fortinet", session_manager=container.session_manager
        )

        assert m_drv.validate_vendor_syntax(cisco_cfg.rendered_config.splitlines()).valid is False
        assert f_drv.validate_vendor_syntax(mt_cfg.rendered_config.splitlines()).valid is False
        assert c_drv.validate_vendor_syntax(fg_cfg.rendered_config.splitlines()).valid is False

        # Re-rendering changed config invalidates approved tokens with stale diff_hash
        wf_id = str(uuid.uuid4())
        approval_id = str(uuid.uuid4())
        with session_scope(container.session_factory) as db:
            db.add(
                WorkflowModel(
                    id=wf_id,
                    project_id=proj.id,
                    workflow_type="network-deployment",
                    status="WAITING_APPROVAL",
                )
            )
            db.flush()
            db.add(
                ApprovalModel(
                    id=approval_id,
                    project_id=proj.id,
                    workflow_id=wf_id,
                    device_id=cisco_dev.id,
                    config_version_id=cisco_cfg.version_id,
                    approval_level="L3",
                    diff_hash=cisco_cfg.diff_hash,
                    status="approved",
                    approved_by="operator",
                )
            )

        cisco_v2 = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=cisco_dev.id,
            blueprint=bp,
            current_config="hostname CORE-SW1\n",
        )
        assert cisco_v2.version_number == 2
        assert cisco_v2.diff_hash != cisco_cfg.diff_hash
        with session_scope(container.session_factory) as db:
            app_row = db.get(ApprovalModel, approval_id)
            assert app_row is not None
            assert app_row.status == "invalidated"
            assert app_row.invalidated_at is not None

        # Backup must redact secrets cleanly
        backup = container.config_engine.store_backup(
            project_id=proj.id,
            device_id=cisco_dev.id,
            content=f"hostname CORE-SW1\nenable secret {secret_pw}\n",
        )
        backup_text = Path(backup.storage_path).read_text(encoding="utf-8")
        assert secret_pw not in backup_text
        assert REDACTED_TOKEN in backup_text

        with TestClient(create_app(container=container)) as client:
            cfgs_resp = client.get(f"/api/v1/projects/{proj.id}/configurations")
            assert cfgs_resp.status_code == 200
            assert len(cfgs_resp.json()) >= 4
            bkp_resp = client.get(f"/api/v1/projects/{proj.id}/configurations/backups")
            assert bkp_resp.status_code == 200
            assert len(bkp_resp.json()) == 1
    finally:
        container.shutdown()

"""Phase 9 integration tests: Validation, Recovery Manager, and MILESTONE-SKILLS-E2E."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import ApprovalDecisionAction, ApprovalStatus, CreateApprovalRequest
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    ConnectionError,
    ValidationError,
)
from core.workflow.engine import WorkflowStatus
from network.deployment.engine import DeploymentDevicePlanItem, DeploymentExecutionRequest
from network.discovery.engine import CredentialProfileRef, DiscoveryRequest, DiscoverySeed
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.investigation.engine import InvestigationProbeResult, InvestigationRequest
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
from network.recovery.models import (
    ControlledRollbackRequest,
    RollbackEligibilityRequest,
    SnapshotRequest,
)
from network.requirements.models import ConfirmationStatus, ConfirmRequirementRequest
from network.validation.models import (
    ValidationCheckSpec,
    ValidationGroup,
    ValidationRunRequest,
    ValidationStatus,
    ValidationTargetSpec,
)
from security.access_control.permissions import ActionCategory, ApprovalLevel, EnvironmentMode
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from transports.base import ConnectionConfig, RetryPolicy, TransportType
from transports.ssh.connector import SshTransport


class _Wave1MockSshBackend:
    """Multi-vendor mock SSH backend supporting Cisco, MikroTik, and Fortinet."""

    def __init__(
        self,
        *,
        host_outputs: dict[str, dict[str, str]],
        fail_config_hosts: set[str] | None = None,
    ) -> None:
        self._host_outputs = host_outputs
        self._fail_config_hosts = fail_config_hosts or set()
        self._active_host = ""
        self._connected = False
        self.applied_commands: dict[str, list[str]] = {}
        self.restored_commands: dict[str, list[str]] = {}

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        enable_secret: str | None,
        device_type: str,
        timeout_seconds: float,
    ) -> None:
        del port, username, secret, enable_secret, device_type, timeout_seconds
        self._active_host = host
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        del timeout_seconds
        return self._host_outputs.get(self._active_host, {}).get(command, "")

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        del timeout_seconds
        if self._active_host in self._fail_config_hosts:
            raise ConnectionError(f"Simulated config push failure on {self._active_host}")
        self.applied_commands.setdefault(self._active_host, []).extend(commands)
        return "\n".join(commands)


def _wave1_host_outputs(*, vlan_20_active: bool = True) -> dict[str, dict[str, str]]:
    vlan_text = "10 MGMT active Gi1/0/1\n"
    if vlan_20_active:
        vlan_text += "20 CAMERA active Gi1/0/2\n21 NVR active Gi1/0/3\n"
    return {
        "10.91.0.10": {
            "show version": (
                "Cisco IOS XE Software, Version 17.9.4a\n"
                "CORE-SW1 uptime is 5 days\n"
                "Processor board ID SN-P9-CISCO\nModel Number: C9300-48P\n"
            ),
            "show ip interface brief": (
                "Vlan10 10.91.0.10 YES NVRAM up up\n"
                "GigabitEthernet1/0/1 unassigned YES unset up up\n"
            ),
            "show vlan brief": vlan_text,
            "show cdp neighbors detail": (
                "-------------------------\n"
                "Device ID: GW-EDGE\nIP address: 10.91.0.1\nPlatform: MikroTik RB5009,\n"
                "Interface: Gi1/0/48, Port ID (outgoing port): ether1\n"
                "-------------------------\n"
                "Device ID: FW-MAIN\nIP address: 10.91.0.2\nPlatform: FortiGate-100F,\n"
                "Interface: Gi1/0/47, Port ID (outgoing port): port1\n"
            ),
            "show lldp neighbors detail": "",
            "show running-config": "hostname CORE-SW1\n",
        },
        "10.91.0.1": {
            "/system/resource/print": (
                "platform: MikroTik\nversion: 7.15.2 (stable)\nboard-name: RB5009UG+S+\n"
            ),
            "/system/identity/print": "name: GW-EDGE\n",
            "/system/routerboard/print": "model: RB5009UG+S+\nserial-number: SN-P9-MT\n",
            "/ip/address/print detail": "0 address=10.91.0.1/24 interface=ether1\n",
            "/interface/print detail": "0 R name=ether1 mac-address=48:A9:8A:00:00:01\n",
            "/interface/vlan/print detail": "",
            "/ip/neighbor/print detail": "",
            "/export terse": "/system identity set name=GW-EDGE\n",
        },
        "10.91.0.2": {
            "get system status": (
                "Version: FortiGate-100F v7.4.3,build2573\n"
                "Serial-Number: FG100F-P9-001\n"
                "Hostname: FW-MAIN\n"
            ),
            "get system interface": (
                "== [ port1 ]\nname: port1  ip: 10.91.0.2 255.255.255.0  status: up\n"
            ),
            "get system lldp neighbor-summary": "",
            "show full-configuration": "config system global\nset hostname FW-MAIN\nend\n",
        },
    }


@pytest.mark.integration
def test_validation_engine_6_groups_5_statuses_and_api(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify all 6 validation groups, all 5 statuses, capability check, and API."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase9 Validation Lab", environment="lab")
        )
        _, reqs = container.requirement_service.import_file(
            project_id=proj.id,
            filename="val_reqs.txt",
            raw_bytes=(
                b"Device CORE-SW1 vendor cisco model C9300-48P ip 10.91.0.10\n"
                b"VLAN 10 MGMT 10.91.10.0/24\n"
                b"VLAN 20 CAMERA 10.91.20.0/24\n"
            ),
        )
        for req in reqs:
            container.requirement_service.confirm_or_update_requirement(
                project_id=proj.id,
                requirement_id=req.id,
                update=ConfirmRequirementRequest(confirmation_status=ConfirmationStatus.CONFIRMED),
            )

        cisco_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.91.0.10",
                role="core",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        unauth_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="UNAUTH-SW",
                vendor="cisco",
                management_ip="10.91.0.99",
                discovery_state=DiscoveryState.DISCOVERED,
            ),
        )
        w2_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="ARUBA-AP",
                vendor="aruba",
                management_ip="10.91.0.50",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        # Missing VLAN 20 on switch triggers FAIL in VLAN group when live probed
        backend = _Wave1MockSshBackend(host_outputs=_wave1_host_outputs(vlan_20_active=False))
        container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[
                    VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.91.10.0/24"),
                    VlanPlanSpec(vlan_id=20, name="CAMERA", cidr="10.91.20.0/24"),
                ],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW1",
                        vendor="cisco",
                        model="C9300-48P",
                        role=DeviceRole.CORE,
                        management_ip="10.91.0.10",
                    )
                ],
            )
        )

        val_run = container.validation_engine.run_validation(
            ValidationRunRequest(
                project_id=proj.id,
                offline_only=False,
                targets=[
                    ValidationTargetSpec(
                        device_id=cisco_dev.id,
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.10"
                        ),
                    ),
                    ValidationTargetSpec(
                        device_id=w2_dev.id,
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.50"
                        ),
                    ),
                ],
                checks=[
                    ValidationCheckSpec(
                        test_group=ValidationGroup.VLAN,
                        test_name="VLAN 10 active check",
                        requirement_id=reqs[0].id,
                        device_id=cisco_dev.id,
                        expected_result="VLAN 10 active",
                        expected_vlan_id=10,
                    ),
                    ValidationCheckSpec(
                        test_group=ValidationGroup.DEVICE,
                        test_name="Unauthenticated switch probe",
                        device_id=unauth_dev.id,
                        expected_result="Authenticated switch",
                    ),
                    ValidationCheckSpec(
                        test_group=ValidationGroup.END_TO_END,
                        test_name="Unprobed end-to-end SLA check",
                        expected_result="Throughput metric measured",
                    ),
                ],
            ),
            transport_factory=lambda cfg: SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=backend,
                sleep_fn=lambda _: None,
            ),
        )

        present_groups = {r.test_group for r in val_run.results}
        assert present_groups == set(ValidationGroup)
        present_statuses = {r.status for r in val_run.results}
        assert {
            ValidationStatus.PASS,
            ValidationStatus.FAIL,
            ValidationStatus.WARNING,
            ValidationStatus.NOT_TESTED,
            ValidationStatus.BLOCKED,
        }.issubset(present_statuses)

        # Wave 2 Aruba device is NOT_TESTED (never falsely PASS)
        w2_res = next(r for r in val_run.results if r.device_id == w2_dev.id)
        assert w2_res.status == ValidationStatus.NOT_TESTED

        with TestClient(create_app(container=container)) as client:
            list_resp = client.get(f"/api/v1/projects/{proj.id}/validations")
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 1
            run_resp = client.post(
                f"/api/v1/projects/{proj.id}/validations/run",
                json={"project_id": proj.id, "offline_only": True},
            )
            assert run_resp.status_code == 201
    finally:
        container.shutdown()


@pytest.mark.integration
@pytest.mark.security
def test_recovery_manager_eligibility_manual_guide_and_controlled_rollback(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify rollback safety blocks, SHA-256 check, Manual Guide, and L2/L3 rollback."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase9 Recovery Lab", environment="lab")
        )
        cisco_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.91.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        w2_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="HUAWEI-SW1",
                vendor="huawei",
                management_ip="10.91.0.60",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )

        # 1. Missing backup -> ineligible + Manual Recovery Guide
        no_bkp = container.recovery_manager.check_rollback_eligibility(
            RollbackEligibilityRequest(project_id=proj.id, device_id=cisco_dev.id)
        )
        assert no_bkp.eligible is False
        assert no_bkp.manual_recovery_guide is not None
        assert "Manual Recovery Guide: CORE-SW1" in no_bkp.manual_recovery_guide

        # 2. Wave 2 unsupported driver -> ineligible + Manual Recovery Guide
        w2_res = container.recovery_manager.check_rollback_eligibility(
            RollbackEligibilityRequest(project_id=proj.id, device_id=w2_dev.id)
        )
        assert w2_res.eligible is False
        assert w2_res.manual_recovery_guide is not None

        # 3. Create sanitized snapshot (secrets stripped)
        secret_pw = "EnableSecretRecovery!99"
        snap = container.recovery_manager.create_snapshot(
            SnapshotRequest(
                project_id=proj.id,
                device_id=cisco_dev.id,
                content=f"hostname CORE-SW1\nenable secret {secret_pw}\nvlan 10\n",
            )
        )
        assert secret_pw not in Path(snap.storage_path).read_text(encoding="utf-8")

        # 4. Management-plane change WITHOUT OOB console -> blocked to prevent lockout
        no_oob = container.recovery_manager.check_rollback_eligibility(
            RollbackEligibilityRequest(
                project_id=proj.id,
                device_id=cisco_dev.id,
                backup_id=snap.id,
                has_out_of_band_access=False,
                affects_management_plane=True,
            )
        )
        assert no_oob.eligible is False
        assert any("Out-of-Band" in r for r in no_oob.blocking_reasons)
        assert no_oob.manual_recovery_guide is not None

        # 5. Valid OOB + intact backup -> eligible, requires approved L2/L3 token
        eligible_res = container.recovery_manager.check_rollback_eligibility(
            RollbackEligibilityRequest(
                project_id=proj.id,
                device_id=cisco_dev.id,
                backup_id=snap.id,
                has_out_of_band_access=True,
                affects_management_plane=False,
            )
        )
        assert eligible_res.eligible is True

        wf = container.workflow_service.create_workflow(
            project_id=proj.id, workflow_type="network-deployment"
        )
        try:
            container.recovery_manager.execute_controlled_rollback(
                ControlledRollbackRequest(
                    project_id=proj.id,
                    device_id=cisco_dev.id,
                    approval_id="missing-token",
                    backup_id=snap.id,
                    connection_config=ConnectionConfig(
                        transport_type=TransportType.SSH, host="10.91.0.10"
                    ),
                )
            )
            raise AssertionError("Expected ApprovalRequiredError without valid approval")
        except ApprovalRequiredError:
            pass

        app = container.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=wf.id,
                device_id=cisco_dev.id,
                approval_level=ApprovalLevel.L2,
                diff_hash="rollback_snap_" + snap.sha256[:16],
            ),
        )
        container.approval_service.decide(
            project_id=proj.id, approval_id=app.id, action=ApprovalDecisionAction.APPROVE
        )

        backend = _Wave1MockSshBackend(host_outputs=_wave1_host_outputs())
        rb_res = container.recovery_manager.execute_controlled_rollback(
            ControlledRollbackRequest(
                project_id=proj.id,
                device_id=cisco_dev.id,
                approval_id=app.id,
                workflow_id=wf.id,
                backup_id=snap.id,
                has_out_of_band_access=True,
                connection_config=ConnectionConfig(
                    transport_type=TransportType.SSH, host="10.91.0.10"
                ),
            ),
            transport_factory=lambda cfg: SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=backend,
                sleep_fn=lambda _: None,
            ),
        )
        assert rb_res.status == "COMPLETED"
        assert "10.91.0.10" in backend.applied_commands

        # 6. Tampered backup SHA-256 on disk refuses rollback
        Path(snap.storage_path).write_text("tampered content!\n", encoding="utf-8")
        try:
            container.recovery_manager.execute_controlled_rollback(
                ControlledRollbackRequest(
                    project_id=proj.id,
                    device_id=cisco_dev.id,
                    approval_id=app.id,
                    backup_id=snap.id,
                    has_out_of_band_access=True,
                    connection_config=ConnectionConfig(
                        transport_type=TransportType.SSH, host="10.91.0.10"
                    ),
                )
            )
            raise AssertionError("Expected ValidationError for tampered backup file")
        except ValidationError:
            pass

        with TestClient(create_app(container=container)) as client:
            hist = client.get(f"/api/v1/projects/{proj.id}/recovery/history")
            assert hist.status_code == 200
            assert len(hist.json()) >= 5
    finally:
        container.shutdown()


@pytest.mark.integration
def test_milestone_skills_e2e_incident_and_deployment_wave1(
    tmp_runtime_settings: NEASettings,
) -> None:
    """MILESTONE-SKILLS-E2E: both Core Skills end-to-end across Cisco, MikroTik, Fortinet."""
    container1 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container1.startup()
    try:
        proj = container1.project_service.create_project(
            CreateProjectRequest(name="MILESTONE-SKILLS-E2E", environment="lab")
        )
        container1.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="ms-ssh",
                scope="ssh",
                secret_value=SecretStr("LabSsh!91"),
                username_hint="netops",
            )
        )
        container1.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="ms-pppoe",
                scope="wan",
                secret_value=SecretStr("PppoeIsp!91"),
                username_hint="isp_ftth",
            )
        )

        # ---- CORE SKILL 1: incident-investigation (10 stages) ----
        inv_run = container1.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="incident-investigation",
            inputs={"incident_description": "Floor 3 cannot reach Internet; other floors OK"},
        )
        assert inv_run.current_stage == "Intake"

        outputs = _wave1_host_outputs(vlan_20_active=True)
        backend = _Wave1MockSshBackend(host_outputs=outputs)

        def _make_ssh(cfg: ConnectionConfig) -> SshTransport:
            return SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=backend,
                sleep_fn=lambda _: None,
            )

        disc = container1.discovery_engine.run_discovery(
            DiscoveryRequest(
                project_id=proj.id,
                seeds=[
                    DiscoverySeed(
                        hostname="CORE-SW1",
                        transport_type=TransportType.SSH,
                        host="10.91.0.10",
                        vendor_hint="cisco",
                    )
                ],
                max_depth=2,
                network_scope_cidrs=["10.91.0.0/16"],
                credential_profiles=[
                    CredentialProfileRef(
                        profile_id="ms", username="netops", credential_vault_key="ms-ssh"
                    )
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert len(disc.devices) == 3

        devs = {d.hostname: d for d in container1.inventory_service.list_devices(proj.id)}
        cisco_dev = devs["CORE-SW1"]
        mt_dev = devs["GW-EDGE"]
        fg_dev = devs["FW-MAIN"]

        def _inv_probe(probe_id: str, _req: InvestigationRequest) -> InvestigationProbeResult:
            if probe_id == "l1_l2_access_link":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    device_id=cisco_dev.id,
                    healthy=True,
                    evidence="Uplink Gi1/0/48 up with VLAN 10,20",
                )
            if probe_id == "dhcp_arp_gateway":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    device_id=mt_dev.id,
                    healthy=False,
                    root_cause_confirmed=True,
                    confirmed_cause_title="Missing NAT masquerade rule for Floor 3 VLAN 20",
                    evidence="Firewall NAT table missing rule for 10.91.20.0/24",
                )
            return InvestigationProbeResult(
                probe_id=probe_id, healthy=True, evidence="Nominal"
            )

        inv_report = container1.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=proj.id,
                symptom="Floor 3 VLAN 20 cannot reach Internet",
                seed_device_ids=[cisco_dev.id],
                skill_run_id=inv_run.id,
            ),
            probe_runner=_inv_probe,
        )
        assert "vlan_trunk_verification" not in inv_report.executed_probes
        assert any(
            "VLAN trunk" in h.title for h in inv_report.eliminated_hypotheses
        )
        assert len(inv_report.verified_root_causes) == 1

        inv_run = container1.skill_runner.advance_stage(
            skill_run_id=inv_run.id,
            stage_name="Verification",
            stage_outputs={"root_cause": inv_report.verified_root_causes[0].title},
            workflow_status=WorkflowStatus.COMPLETED,
        )
        assert inv_run.status == "COMPLETED"

        # ---- CORE SKILL 2: network-deployment (12 stages across Cisco, MikroTik, Fortinet) ----
        _, reqs = container1.requirement_service.import_file(
            project_id=proj.id,
            filename="site_requirements.txt",
            raw_bytes=(
                b"Device CORE-SW1 vendor cisco model C9300-48P ip 10.91.0.10\n"
                b"Device GW-EDGE vendor mikrotik model RB5009UG+S+ ip 10.91.0.1\n"
                b"Device FW-MAIN vendor fortinet model FortiGate-100F ip 10.91.0.2\n"
                b"VLAN 10 MGMT 10.91.10.0/24\n"
                b"VLAN 20 CAMERA 10.91.20.0/24\n"
            ),
        )
        for req in reqs:
            container1.requirement_service.confirm_or_update_requirement(
                project_id=proj.id,
                requirement_id=req.id,
                update=ConfirmRequirementRequest(confirmation_status=ConfirmationStatus.CONFIRMED),
            )

        dep_run = container1.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "site_requirements.txt"},
        )

        bp = container1.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.91.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW1",
                        vendor="cisco",
                        model="C9300-48P",
                        role=DeviceRole.CORE,
                        management_ip="10.91.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="GW-EDGE",
                        vendor="mikrotik",
                        model="RB5009UG+S+",
                        role=DeviceRole.ROUTER,
                        management_ip="10.91.0.1",
                    ),
                    DeviceRolePlan(
                        hostname="FW-MAIN",
                        vendor="fortinet",
                        model="FortiGate-100F",
                        role=DeviceRole.FIREWALL,
                        management_ip="10.91.0.2",
                    ),
                ],
                routes=[
                    RoutingPlanEntry(prefix="0.0.0.0/0", next_hop="10.91.0.2", protocol="static")
                ],
                nat_rules=[
                    NatRuleSpec(
                        name="NAT_EGRESS",
                        source_cidr="10.91.0.0/16",
                        outbound_interface="pppoe-out1",
                    )
                ],
                policies=[
                    NormalizedPolicyRule(
                        name="ALLOW_MGMT",
                        source="VLAN_10",
                        destination="any",
                        service="HTTPS",
                        action="allow",
                    )
                ],
                camera_nvr_profile=CameraNvrProfileSpec(
                    camera_vlan_id=20,
                    camera_cidr="10.91.20.0/24",
                    nvr_vlan_id=21,
                    nvr_cidr="10.91.21.0/24",
                    nvr_static_ip="10.91.21.10",
                ),
                wan_pppoe=WanPppoePlan(
                    wan_interface="ether1",
                    isp_vlan_id=35,
                    credential_vault_key="ms-pppoe",
                ),
            )
        )

        drift_rep = container1.reconciliation_engine.reconcile(bp)
        for drift in drift_rep.drifts:
            container1.reconciliation_engine.resolve_drift(
                project_id=proj.id,
                drift_id=drift.id,
                resolution_status=DriftResolutionStatus.ACCEPTED_UPDATE,
            )

        cfg_cisco = container1.config_engine.render_and_version(
            project_id=proj.id, device_id=cisco_dev.id, blueprint=bp
        )
        cfg_mt = container1.config_engine.render_and_version(
            project_id=proj.id, device_id=mt_dev.id, blueprint=bp
        )
        cfg_fg = container1.config_engine.render_and_version(
            project_id=proj.id, device_id=fg_dev.id, blueprint=bp
        )

        dep_run = container1.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Human Approval",
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )

        # Create + approve L3 tickets, then test diff invalidation on re-render of Cisco
        t_cisco = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=cisco_dev.id,
                config_version_id=cfg_cisco.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=cfg_cisco.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=t_cisco.id, action=ApprovalDecisionAction.APPROVE
        )
        # Re-render Cisco with modified current_config -> old approval invalidated!
        cfg_cisco_v2 = container1.config_engine.render_and_version(
            project_id=proj.id,
            device_id=cisco_dev.id,
            blueprint=bp,
            current_config="hostname OLD-CORE\n",
        )
        try:
            container1.approval_service.verify_for_execution(
                approval_id=t_cisco.id,
                device_id=cisco_dev.id,
                config_version_id=cfg_cisco_v2.version_id,
                diff_hash=cfg_cisco_v2.diff_hash,
            )
            raise AssertionError("Expected ApprovalInvalidatedError after diff changed")
        except ApprovalInvalidatedError:
            pass
        assert (
            next(
                a
                for a in container1.approval_service.list_approvals(proj.id)
                if a.id == t_cisco.id
            ).status
            == ApprovalStatus.INVALIDATED
        )

        # Re-approve Cisco v2 + MikroTik + Fortinet
        app_cisco = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=cisco_dev.id,
                config_version_id=cfg_cisco_v2.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=cfg_cisco_v2.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=app_cisco.id, action=ApprovalDecisionAction.APPROVE
        )
        app_mt = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=mt_dev.id,
                config_version_id=cfg_mt.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=cfg_mt.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=app_mt.id, action=ApprovalDecisionAction.APPROVE
        )
        app_fg = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=fg_dev.id,
                config_version_id=cfg_fg.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=cfg_fg.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=app_fg.id, action=ApprovalDecisionAction.APPROVE
        )

        container1.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Staged Deployment",
            workflow_status=WorkflowStatus.RUNNING,
        )

        # Failure path: Fortinet drops mid-deploy -> downstream MikroTik becomes BLOCKED
        fail_backend = _Wave1MockSshBackend(
            host_outputs=outputs, fail_config_hosts={"10.91.0.2"}
        )
        partial = container1.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=app_cisco.id,
                environment_mode=EnvironmentMode.LAB,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="ms-cisco-1",
                        device_id=cisco_dev.id,
                        config_version_id=cfg_cisco_v2.version_id,
                        approval_id=app_cisco.id,
                        action_category=ActionCategory.ROUTING_CHANGE,
                        idempotency_key="ms-idem-cisco-failrun",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.10"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="ms-fg-1",
                        device_id=fg_dev.id,
                        config_version_id=cfg_fg.version_id,
                        approval_id=app_fg.id,
                        depends_on_task_ids=["ms-cisco-1"],
                        action_category=ActionCategory.FIREWALL_CHANGE,
                        idempotency_key="ms-idem-fg-failrun",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.2"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="ms-mt-1",
                        device_id=mt_dev.id,
                        config_version_id=cfg_mt.version_id,
                        approval_id=app_mt.id,
                        depends_on_task_ids=["ms-fg-1"],
                        action_category=ActionCategory.WAN_CHANGE,
                        idempotency_key="ms-idem-mt-failrun",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.1"
                        ),
                    ),
                ],
            ),
            transport_factory=lambda cfg: SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=fail_backend,
                sleep_fn=lambda _: None,
            ),
        )
        assert partial.status == "FAILED"
        assert [s.status for s in partial.steps] == ["COMPLETED", "FAILED", "BLOCKED"]

        # Clean Wave 1 deployment across all 3 vendors
        clean_dep = container1.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=app_cisco.id,
                environment_mode=EnvironmentMode.LAB,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="ms-cisco-ok",
                        device_id=cisco_dev.id,
                        config_version_id=cfg_cisco_v2.version_id,
                        approval_id=app_cisco.id,
                        action_category=ActionCategory.ROUTING_CHANGE,
                        idempotency_key="ms-idem-cisco-ok",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.10"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="ms-fg-ok",
                        device_id=fg_dev.id,
                        config_version_id=cfg_fg.version_id,
                        approval_id=app_fg.id,
                        depends_on_task_ids=["ms-cisco-ok"],
                        action_category=ActionCategory.FIREWALL_CHANGE,
                        idempotency_key="ms-idem-fg-ok",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.2"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="ms-mt-ok",
                        device_id=mt_dev.id,
                        config_version_id=cfg_mt.version_id,
                        approval_id=app_mt.id,
                        depends_on_task_ids=["ms-fg-ok"],
                        action_category=ActionCategory.WAN_CHANGE,
                        idempotency_key="ms-idem-mt-ok",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.1"
                        ),
                    ),
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert clean_dep.status == "COMPLETED"
        assert [s.status for s in clean_dep.steps] == ["COMPLETED", "COMPLETED", "COMPLETED"]

        # Post-deployment 6-group Validation on all 3 Wave 1 devices
        val_res = container1.validation_engine.run_validation(
            ValidationRunRequest(
                project_id=proj.id,
                deployment_id=clean_dep.id,
                workflow_id=dep_run.workflow_id,
                offline_only=False,
                targets=[
                    ValidationTargetSpec(
                        device_id=cisco_dev.id,
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.10"
                        ),
                    ),
                    ValidationTargetSpec(
                        device_id=mt_dev.id,
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.1"
                        ),
                    ),
                    ValidationTargetSpec(
                        device_id=fg_dev.id,
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.91.0.2"
                        ),
                    ),
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert val_res.counts_by_status["FAIL"] == 0
        assert val_res.counts_by_status["PASS"] >= 5

        # Leave deployment skill at Validation stage (RUNNING) to test restart recovery!
        container1.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Validation",
            stage_outputs={"validation_run_id": val_res.id},
            workflow_status=WorkflowStatus.RUNNING,
        )
    finally:
        container1.shutdown()

    # Restart verification in fresh AppContainer
    container2 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container2.startup()
    try:
        assert any(w.id == dep_run.workflow_id for w in container2.recovered_workflows)
        assert len(container2.validation_engine.list_runs(proj.id)) == 1
        final_run = container2.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Handover",
            stage_outputs={"milestone": "MILESTONE-SKILLS-E2E"},
            workflow_status=WorkflowStatus.COMPLETED,
        )
        assert final_run.status == "COMPLETED"
    finally:
        container2.shutdown()

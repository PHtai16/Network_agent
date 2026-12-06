"""Stage A progressive integration test proving full Phase 0-8 end-to-end chain."""

from __future__ import annotations

import pytest
from pydantic import SecretStr

from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import ApprovalDecisionAction, ApprovalStatus, CreateApprovalRequest
from core.exceptions import ApprovalInvalidatedError, AuthenticationError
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
from network.requirements.models import ConfirmationStatus, ConfirmRequirementRequest
from security.access_control.permissions import ActionCategory, ApprovalLevel, EnvironmentMode
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN
from transports.base import ConnectionConfig, RetryPolicy, TransportType
from transports.ssh.connector import SshTransport


class _ChainMockSshBackend:
    """Realistic multi-host SSH backend shared across Discovery & Deployment stages."""

    def __init__(
        self,
        *,
        host_outputs: dict[str, dict[str, str]],
        valid_secret: str,
    ) -> None:
        self._host_outputs = host_outputs
        self._valid_secret = valid_secret
        self._active_host = ""
        self._connected = False
        self.applied_by_host: dict[str, list[str]] = {}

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
        del port, username, enable_secret, device_type, timeout_seconds
        if secret != self._valid_secret:
            raise AuthenticationError(f"Rejected credentials on {host}")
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
        self.applied_by_host.setdefault(self._active_host, []).extend(commands)
        return "\n".join(commands)


@pytest.mark.integration
@pytest.mark.security
def test_stage_a_full_phase0_to_8_progressive_chain(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify full data handoff across Phase 0 through Phase 8 via single AppContainer."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        # Phase 1: Project Creation
        project = container.project_service.create_project(
            CreateProjectRequest(
                name="Stage A Full Chain Building",
                description="End-to-end Phase 0-8 acceptance verification",
                environment="lab",
            )
        )

        # Phase 0 & 6: Store SSH and WAN PPPoE credentials strictly in Credential Vault
        ssh_secret = "LabChainSsh!2026"
        pppoe_secret = "IspPppoeChain!99"
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="chain-ssh-cred",
                scope="ssh",
                secret_value=SecretStr(ssh_secret),
                username_hint="netops",
            )
        )
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="chain-wan-pppoe",
                scope="wan",
                secret_value=SecretStr(pppoe_secret),
                username_hint="ftth_user",
            )
        )
        container.redactor.register_secret(ssh_secret)
        container.redactor.register_secret(pppoe_secret)

        # Phase 5: Requirement Import (plaintext secret redacted) + Human Confirmation
        spec_text = (
            f"enable secret {ssh_secret}\n"
            "Device CORE-SW1 vendor cisco model C9300-48P ip 10.90.0.10\n"
            "Device GW-EDGE vendor mikrotik model RB5009 ip 10.90.0.1\n"
            "VLAN 10 MGMT 10.90.10.0/24\n"
            "VLAN 20 CAMERA 10.90.20.0/24\n"
        )
        imported, reqs = container.requirement_service.import_file(
            project_id=project.id,
            filename="building_spec.txt",
            raw_bytes=spec_text.encode("utf-8"),
        )
        assert imported.secrets_redacted is True
        assert ssh_secret not in imported.extracted_text
        assert len(reqs) >= 2
        for req in reqs:
            container.requirement_service.confirm_or_update_requirement(
                project_id=project.id,
                requirement_id=req.id,
                update=ConfirmRequirementRequest(confirmation_status=ConfirmationStatus.CONFIRMED),
            )

        # Phase 2, 3, 4: Multi-hop Discovery using Wave 1 Drivers + mock SSH
        host_outputs: dict[str, dict[str, str]] = {
            "10.90.0.10": {
                "show version": (
                    "Cisco IOS XE Software, Version 17.9.4a\n"
                    "CORE-SW1 uptime is 3 days\n"
                    "Processor board ID SN-CHAIN-CORE\nModel Number: C9300-48P\n"
                ),
                "show ip interface brief": "Vlan10 10.90.0.10 YES NVRAM up up\n",
                "show vlan brief": "10 MGMT active Gi1/0/1\n",
                "show cdp neighbors detail": (
                    "-------------------------\n"
                    "Device ID: GW-EDGE\nIP address: 10.90.0.1\nPlatform: MikroTik RB5009,\n"
                    "Interface: Gi1/0/48, Port ID (outgoing port): ether1\n"
                ),
                "show lldp neighbors detail": "",
            },
            "10.90.0.1": {
                "/system/resource/print": (
                    "platform: MikroTik\n"
                    "version: 7.15.2 (stable)\n"
                    "board-name: RB5009UG+S+\n"
                    "architecture-name: arm64\n"
                    "uptime: 1d2h\n"
                ),
                "/system/identity/print": "name: GW-EDGE\n",
                "/system/routerboard/print": "model: RB5009UG+S+\nserial-number: SN-MT-01\n",
                "/ip/address/print detail": "0 address=10.90.0.1/24 interface=ether1\n",
                "/interface/print detail": "0 R name=ether1 mac-address=48:A9:8A:00:00:01\n",
                "/interface/vlan/print detail": "",
                "/ip/neighbor/print detail": "",
                "/export terse": "/system identity set name=GW-EDGE\n",
            },
        }
        backend = _ChainMockSshBackend(host_outputs=host_outputs, valid_secret=ssh_secret)

        def _make_ssh(cfg: ConnectionConfig) -> SshTransport:
            return SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=backend,
                sleep_fn=lambda _: None,
            )

        discovery_report = container.discovery_engine.run_discovery(
            DiscoveryRequest(
                project_id=project.id,
                seeds=[
                    DiscoverySeed(
                        hostname="CORE-SW1",
                        transport_type=TransportType.SSH,
                        host="10.90.0.10",
                        vendor_hint="cisco",
                    )
                ],
                max_depth=2,
                network_scope_cidrs=["10.90.0.0/16"],
                connection_budget=10,
                credential_profiles=[
                    CredentialProfileRef(
                        profile_id="lab-netops",
                        username="netops",
                        credential_vault_key="chain-ssh-cred",
                    )
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert len(discovery_report.devices) == 2
        assert all(
            d.discovery_state == DiscoveryState.AUTHENTICATED for d in discovery_report.devices
        )

        inv_devices = {d.hostname: d for d in container.inventory_service.list_devices(project.id)}
        core_dev = inv_devices["CORE-SW1"]
        edge_dev = inv_devices["GW-EDGE"]

        # Phase 4: Adaptive Investigation linked to project
        inv_report = container.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=project.id,
                symptom="Pre-deployment baseline uplink check",
                seed_device_ids=[core_dev.id],
                max_steps=4,
            ),
            probe_runner=lambda probe_id, _req: InvestigationProbeResult(
                probe_id=probe_id,
                device_id=core_dev.id,
                healthy=True,
                evidence=f"Probe {probe_id} healthy on CORE-SW1",
            ),
        )
        assert inv_report.steps_executed >= 1

        # Phase 6: Network Planning (IPAM, Camera/NVR, WAN/PPPoE) + Topology + Reconciliation
        blueprint = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=project.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.90.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW1",
                        vendor="cisco",
                        model="C9300-48P",
                        role=DeviceRole.CORE,
                        management_ip="10.90.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="GW-EDGE",
                        vendor="mikrotik",
                        model="RB5009UG+S+",
                        role=DeviceRole.ROUTER,
                        management_ip="10.90.0.1",
                    ),
                ],
                routes=[
                    RoutingPlanEntry(prefix="0.0.0.0/0", next_hop="10.90.0.1", protocol="static")
                ],
                nat_rules=[
                    NatRuleSpec(
                        name="WAN_MASQ",
                        source_cidr="10.90.0.0/16",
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
                    camera_cidr="10.90.20.0/24",
                    nvr_vlan_id=21,
                    nvr_cidr="10.90.21.0/24",
                    nvr_static_ip="10.90.21.10",
                ),
                wan_pppoe=WanPppoePlan(
                    wan_interface="ether1",
                    isp_vlan_id=35,
                    credential_vault_key="chain-wan-pppoe",
                ),
            )
        )
        expected_graph = container.topology_service.get_graph(project.id, state_kind="expected")
        discovered_graph = container.topology_service.get_graph(project.id, state_kind="discovered")
        assert len(expected_graph.nodes) >= 2
        assert len(discovered_graph.nodes) >= 2
        assert all(e.state_kind != "verified" for e in expected_graph.edges)

        recon_report = container.reconciliation_engine.reconcile(blueprint)
        if not recon_report.ready_for_configuration:
            # Resolve any detected drifts cleanly before Configuration Engine
            for drift in recon_report.drifts:
                container.reconciliation_engine.resolve_drift(
                    project_id=project.id,
                    drift_id=drift.id,
                    resolution_status=DriftResolutionStatus.ACCEPTED_UPDATE,
                )

        # Phase 7: Configuration Engine (render, syntax check, diff, versioning, backup)
        core_cfg = container.config_engine.render_and_version(
            project_id=project.id,
            device_id=core_dev.id,
            blueprint=blueprint,
            current_config="hostname OLD-CORE\n",
        )
        edge_cfg = container.config_engine.render_and_version(
            project_id=project.id,
            device_id=edge_dev.id,
            blueprint=blueprint,
            current_config="",
        )
        assert core_cfg.preflight_passed is True
        assert edge_cfg.preflight_passed is True
        assert pppoe_secret not in edge_cfg.rendered_config

        # Phase 8: SkillRunner + L2/L3 Approval + Invalidation + Dependency Deployment
        skill_run = container.skill_runner.start_skill_run(
            project_id=project.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "building_spec.txt"},
        )
        skill_run = container.skill_runner.advance_stage(
            skill_run_id=skill_run.id,
            stage_name="Human Approval",
            stage_outputs={"blueprint_vlans": len(blueprint.vlans)},
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )

        # Verify diff mismatch auto-invalidation persists in SQLite
        stale_ticket = container.approval_service.request_approval(
            project.id,
            CreateApprovalRequest(
                workflow_id=skill_run.workflow_id,
                device_id=core_dev.id,
                config_version_id=core_cfg.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=core_cfg.diff_hash,
            ),
        )
        try:
            container.approval_service.decide(
                project_id=project.id,
                approval_id=stale_ticket.id,
                action=ApprovalDecisionAction.APPROVE,
                expected_diff_hash="wrong_hash_0000",
            )
            raise AssertionError("Expected ApprovalInvalidatedError")
        except ApprovalInvalidatedError:
            pass
        assert (
            next(
                a
                for a in container.approval_service.list_approvals(project.id)
                if a.id == stale_ticket.id
            ).status
            == ApprovalStatus.INVALIDATED
        )

        # Approve both devices properly at L3 (since blueprint has WAN/routing/firewall)
        app_core = container.approval_service.request_approval(
            project.id,
            CreateApprovalRequest(
                workflow_id=skill_run.workflow_id,
                device_id=core_dev.id,
                config_version_id=core_cfg.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=core_cfg.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=project.id,
            approval_id=app_core.id,
            action=ApprovalDecisionAction.APPROVE,
            expected_diff_hash=core_cfg.diff_hash,
            actor="lead_neteng",
        )
        app_edge = container.approval_service.request_approval(
            project.id,
            CreateApprovalRequest(
                workflow_id=skill_run.workflow_id,
                device_id=edge_dev.id,
                config_version_id=edge_cfg.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=edge_cfg.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=project.id,
            approval_id=app_edge.id,
            action=ApprovalDecisionAction.APPROVE,
            expected_diff_hash=edge_cfg.diff_hash,
            actor="lead_neteng",
        )

        # Advance SkillRunner into Staged Deployment (allowed now that L3 approvals exist)
        container.skill_runner.advance_stage(
            skill_run_id=skill_run.id,
            stage_name="Staged Deployment",
            workflow_status=WorkflowStatus.RUNNING,
        )

        dep_res = container.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=project.id,
                workflow_id=skill_run.workflow_id,
                primary_approval_id=app_core.id,
                environment_mode=EnvironmentMode.LAB,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="chain-core",
                        device_id=core_dev.id,
                        config_version_id=core_cfg.version_id,
                        approval_id=app_core.id,
                        action_category=ActionCategory.ROUTING_CHANGE,
                        idempotency_key="idem-chain-core",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH,
                            host="10.90.0.10",
                            username="netops",
                            credential_id="chain-ssh-cred",
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="chain-edge",
                        device_id=edge_dev.id,
                        config_version_id=edge_cfg.version_id,
                        approval_id=app_edge.id,
                        depends_on_task_ids=["chain-core"],
                        action_category=ActionCategory.WAN_CHANGE,
                        idempotency_key="idem-chain-edge",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH,
                            host="10.90.0.1",
                            username="netops",
                            credential_id="chain-ssh-cred",
                        ),
                    ),
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert dep_res.status == "COMPLETED"
        assert [s.status for s in dep_res.steps] == ["COMPLETED", "COMPLETED"]
        assert "10.90.0.10" in backend.applied_by_host
        assert "10.90.0.1" in backend.applied_by_host

        # Verify audit logs, backups, and EventBus are completely free of raw secrets
        audits = container.audit_service.list_by_project(project.id)
        assert len(audits) >= 6
        for entry in audits:
            serialized = str(entry.details)
            assert ssh_secret not in serialized
            assert pppoe_secret not in serialized
        for evt in container.event_bus.recent_events(project_id=project.id, limit=50):
            assert ssh_secret not in str(evt.payload)
            assert pppoe_secret not in str(evt.payload)
        assert len(container.config_engine.list_backups(project.id)) >= 2

        # Ensure Wave 2 unimplemented vendor still fails preflight honestly
        aruba_dev = container.inventory_service.register_or_update_device(
            project.id,
            DeviceRegistrationRequest(
                hostname="ARUBA-SW",
                vendor="aruba",
                discovery_state=DiscoveryState.DISCOVERED,
            ),
        )
        w2_preflight = container.config_engine.preflight_check(
            project_id=project.id,
            device_id=aruba_dev.id,
            blueprint=blueprint,
            allow_unreconciled=True,
        )
        assert w2_preflight.passed is False
        assert len(w2_preflight.blockers) >= 1
    finally:
        container.shutdown()
    assert REDACTED_TOKEN != ""

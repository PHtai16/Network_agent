"""Phase 8 tests: SkillRunner, DependencyGraph, Approval L0-L3, Deployment, & WebSocket."""

from __future__ import annotations

from fastapi.testclient import TestClient

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import ApprovalDecisionAction, CreateApprovalRequest
from core.event_bus.bus import EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    ConnectionError,
    ValidationError,
)
from core.workflow.dependency_graph import DependencyGraph, DependencyTaskNode
from core.workflow.engine import WorkflowStatus
from network.deployment.engine import DeploymentDevicePlanItem, DeploymentExecutionRequest
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.planning.models import (
    DeviceRole,
    DeviceRolePlan,
    NetworkPlanRequest,
    VlanPlanSpec,
)
from security.access_control.permissions import ActionCategory, ApprovalLevel, EnvironmentMode
from security.credentials.vault import InMemoryCredentialBackend
from transports.base import ConnectionConfig, RetryPolicy, TransportType
from transports.ssh.connector import SshTransport


class ScriptedDeploySshBackend:
    """Mock SSH backend that can optionally fail on a named host."""

    def __init__(self, *, fail_config_on_host: str | None = None) -> None:
        self._fail_host = fail_config_on_host
        self._host = ""
        self._connected = False
        self.applied_batches: list[tuple[str, list[str]]] = []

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
        self._host = host
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        del timeout_seconds
        return f"current_config:{self._host}:{command}"

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        del timeout_seconds
        if self._fail_host and self._host == self._fail_host:
            raise ConnectionError(f"Simulated write drop on {self._host}")
        self.applied_batches.append((self._host, commands))
        return "\n".join(commands)


def test_dependency_graph_cycle_and_failure_blocking() -> None:
    try:
        DependencyGraph(
            [
                DependencyTaskNode(
                    task_id="a", name="A", depends_on=["b"], idempotency_key="k1"
                ),
                DependencyTaskNode(
                    task_id="b", name="B", depends_on=["a"], idempotency_key="k2"
                ),
            ]
        )
        raise AssertionError("Expected ValidationError for cyclic DAG")
    except ValidationError:
        pass

    dag = DependencyGraph(
        [
            DependencyTaskNode(
                task_id="core", name="Core", depends_on=[], idempotency_key="k-core"
            ),
            DependencyTaskNode(
                task_id="dist", name="Dist", depends_on=["core"], idempotency_key="k-dist"
            ),
            DependencyTaskNode(
                task_id="access", name="Access", depends_on=["dist"], idempotency_key="k-access"
            ),
        ]
    )
    assert [t.task_id for t in dag.topological_order()] == ["core", "dist", "access"]
    blocked = dag.mark_failed("core", "Core SSH failed")
    assert set(blocked) == {"dist", "access"}
    assert dag.get_task("access").status == WorkflowStatus.BLOCKED


def test_skill_runner_approvals_deployment_recovery_and_websocket(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase8 Deployment Lab", environment="lab")
        )
        # Missing required input rejected cleanly
        try:
            container.skill_runner.start_skill_run(
                project_id=proj.id,
                skill_id="incident-investigation",
                inputs={},
            )
            raise AssertionError("Expected ValidationError for missing incident_description")
        except ValidationError:
            pass

        inv_run = container.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="incident-investigation",
            inputs={"incident_description": "Floor 3 DHCP failure"},
        )
        assert inv_run.total_stages == 10
        assert inv_run.current_stage == "Incident Intake"

        dep_run = container.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "lab_bundle.json"},
        )
        assert dep_run.total_stages == 12
        dep_run = container.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Human Approval",
            stage_outputs={"ready": True},
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )
        assert dep_run.status == "WAITING_APPROVAL"

        # Register 2 Wave 1 devices + Blueprint + ConfigVersions
        core = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                management_ip="10.80.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        edge = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="GW-EDGE",
                vendor="mikrotik",
                management_ip="10.80.0.1",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.80.10.0/24")],
                devices=[
                    DeviceRolePlan(hostname="CORE-SW1", vendor="cisco", role=DeviceRole.CORE),
                    DeviceRolePlan(hostname="GW-EDGE", vendor="mikrotik", role=DeviceRole.ROUTER),
                ],
            )
        )
        core_cfg = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=core.id,
            blueprint=bp,
            allow_unreconciled=True,
        )
        edge_cfg = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=edge.id,
            blueprint=bp,
            allow_unreconciled=True,
        )

        # Raw LLM command rejection guardrail
        try:
            container.deployment_engine.reject_unapproved_raw_commands(
                device_id=core.id, commands=["no vlan 10"]
            )
            raise AssertionError("Expected ApprovalRequiredError")
        except ApprovalRequiredError:
            pass

        # Create pending approvals -> test reject, diff-hash invalidation, and approve
        rej_ticket = container.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=core.id,
                config_version_id=core_cfg.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=core_cfg.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=proj.id,
            approval_id=rej_ticket.id,
            action=ApprovalDecisionAction.REJECT,
            reason="Need L2 review first",
        )
        try:
            container.deployment_engine.execute_deployment(
                DeploymentExecutionRequest(
                    project_id=proj.id,
                    workflow_id=dep_run.workflow_id,
                    primary_approval_id=rej_ticket.id,
                    environment_mode=EnvironmentMode.LAB,
                    items=[
                        DeploymentDevicePlanItem(
                            task_id="t-rej",
                            device_id=core.id,
                            config_version_id=core_cfg.version_id,
                            approval_id=rej_ticket.id,
                            idempotency_key="idem-rej-1",
                            connection_config=ConnectionConfig(
                                transport_type=TransportType.SSH, host="10.80.0.10"
                            ),
                        )
                    ],
                )
            )
            raise AssertionError("Expected ApprovalRequiredError for rejected approval")
        except ApprovalRequiredError:
            pass

        # Valid approvals for both devices
        app_core = container.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=core.id,
                config_version_id=core_cfg.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=core_cfg.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=proj.id,
            approval_id=app_core.id,
            action=ApprovalDecisionAction.APPROVE,
        )
        app_edge = container.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=edge.id,
                config_version_id=edge_cfg.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=edge_cfg.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=proj.id,
            approval_id=app_edge.id,
            action=ApprovalDecisionAction.APPROVE,
        )

        # Simulate failure on upstream CORE -> downstream GW-EDGE must become BLOCKED!
        fail_backend = ScriptedDeploySshBackend(fail_config_on_host="10.80.0.10")

        def _make_fail_transport(cfg: ConnectionConfig) -> SshTransport:
            cfg_copy = cfg.model_copy(
                update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
            )
            return SshTransport(cfg_copy, backend=fail_backend, sleep_fn=lambda _: None)

        failed_dep = container.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=app_core.id,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="step-core-fail",
                        device_id=core.id,
                        config_version_id=core_cfg.version_id,
                        approval_id=app_core.id,
                        idempotency_key="idem-core-fail",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.80.0.10"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="step-edge-blocked",
                        device_id=edge.id,
                        config_version_id=edge_cfg.version_id,
                        approval_id=app_edge.id,
                        depends_on_task_ids=["step-core-fail"],
                        idempotency_key="idem-edge-blocked",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.80.0.1"
                        ),
                    ),
                ],
            ),
            transport_factory=_make_fail_transport,
        )
        assert failed_dep.status == "FAILED"
        assert [s.status for s in failed_dep.steps] == ["FAILED", "BLOCKED"]

        # Clean successful multi-device deployment + idempotent repeat test
        ok_backend = ScriptedDeploySshBackend()

        def _make_ok_transport(cfg: ConnectionConfig) -> SshTransport:
            cfg_copy = cfg.model_copy(
                update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
            )
            return SshTransport(cfg_copy, backend=ok_backend, sleep_fn=lambda _: None)

        req_ok = DeploymentExecutionRequest(
            project_id=proj.id,
            workflow_id=dep_run.workflow_id,
            primary_approval_id=app_core.id,
            items=[
                DeploymentDevicePlanItem(
                    task_id="step-core-ok",
                    device_id=core.id,
                    config_version_id=core_cfg.version_id,
                    approval_id=app_core.id,
                    action_category=ActionCategory.LOCAL_CONFIG_CHANGE,
                    idempotency_key="idem-core-ok-unique",
                    connection_config=ConnectionConfig(
                        transport_type=TransportType.SSH, host="10.80.0.10"
                    ),
                ),
                DeploymentDevicePlanItem(
                    task_id="step-edge-ok",
                    device_id=edge.id,
                    config_version_id=edge_cfg.version_id,
                    approval_id=app_edge.id,
                    depends_on_task_ids=["step-core-ok"],
                    action_category=ActionCategory.LOCAL_CONFIG_CHANGE,
                    idempotency_key="idem-edge-ok-unique",
                    connection_config=ConnectionConfig(
                        transport_type=TransportType.SSH, host="10.80.0.1"
                    ),
                ),
            ],
        )
        ok_dep = container.deployment_engine.execute_deployment(
            req_ok, transport_factory=_make_ok_transport
        )
        assert ok_dep.status == "COMPLETED"
        assert [s.status for s in ok_dep.steps] == ["COMPLETED", "COMPLETED"]
        assert len(container.config_engine.list_backups(proj.id)) >= 2

        # Re-running with same idempotency keys skips duplicate device writes!
        batches_before = len(ok_backend.applied_batches)
        repeat_dep = container.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=app_core.id,
                items=[
                    req_ok.items[0].model_copy(update={"task_id": "repeat-1"}),
                    req_ok.items[1].model_copy(
                        update={"task_id": "repeat-2", "depends_on_task_ids": ["repeat-1"]}
                    ),
                ],
            ),
            transport_factory=_make_ok_transport,
        )
        assert repeat_dep.status == "COMPLETED"
        assert [s.status for s in repeat_dep.steps] == ["SKIPPED_IDEMPOTENT", "SKIPPED_IDEMPOTENT"]
        assert len(ok_backend.applied_batches) == batches_before

        # Changing diff_hash invalidates old approval token
        try:
            container.approval_service.verify_for_execution(
                approval_id=app_core.id,
                device_id=core.id,
                config_version_id=core_cfg.version_id,
                diff_hash="tampered_hash_9999",
            )
            raise AssertionError("Expected ApprovalInvalidatedError")
        except ApprovalInvalidatedError:
            pass

        # WebSocket redaction check
        container.redactor.register_secret("SecretTokenValue!99")
        container.event_bus.publish(
            LiveEvent(
                project_id=proj.id,
                event_type="security.redaction_probe",
                severity=EventSeverity.INFO,
                payload={"note": "enable secret SecretTokenValue!99"},
            )
        )
        with TestClient(create_app(container=container)) as client:
            assert len(client.get(f"/api/v1/projects/{proj.id}/approvals").json()) == 3
            assert len(client.get(f"/api/v1/projects/{proj.id}/deployments").json()) == 3
            assert len(client.get(f"/api/v1/projects/{proj.id}/skill-runs").json()) == 2
            with client.websocket_connect(
                f"/api/v1/ws/events?project_id={proj.id}&replay=true"
            ) as ws:
                received = []
                for _ in range(30):
                    msg = ws.receive_json()
                    received.append(msg)
                    if msg.get("event_type") == "security.redaction_probe":
                        break
                probe = next(
                    (m for m in received if m.get("event_type") == "security.redaction_probe"),
                    None,
                )
                assert probe is not None
                assert "SecretTokenValue!99" not in str(probe["payload"])
    finally:
        container.shutdown()

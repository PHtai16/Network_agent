"""Phase 8 tests: SkillRunner, DependencyGraph, Approval L0-L3, Deployment, & WebSocket."""

from __future__ import annotations

import json
import uuid

from fastapi.testclient import TestClient

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import (
    ApprovalDecisionAction,
    ApprovalStatus,
    CreateApprovalRequest,
)
from core.event_bus.bus import EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    ConflictError,
    ConnectionError,
    NotFoundError,
    ValidationError,
)
from core.skills.runner import INCIDENT_INVESTIGATION_STAGES, NETWORK_DEPLOYMENT_STAGES
from core.workflow.dependency_graph import DependencyGraph, DependencyTaskNode
from core.workflow.engine import WorkflowStatus
from database.models.entities import (
    DeploymentModel,
    DeploymentStepModel,
    SkillRunModel,
    WorkflowTaskModel,
)
from database.session import session_scope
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
from security.redaction.redactor import REDACTED_TOKEN
from transports.base import ConnectionConfig, RetryPolicy, TransportType
from transports.serial.connector import SerialTransport
from transports.ssh.connector import SshTransport


class ScriptedDeploySshBackend:
    """Mock SSH backend that can optionally fail on a named host."""

    def __init__(
        self,
        *,
        fail_config_on_host: str | None = None,
        error_secret: str | None = None,
    ) -> None:
        self._fail_host = fail_config_on_host
        self._error_secret = error_secret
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
            suffix = f" enable secret {self._error_secret}" if self._error_secret else ""
            raise ConnectionError(f"Simulated write drop on {self._host}{suffix}")
        self.applied_batches.append((self._host, commands))
        return "\n".join(commands)


class ScriptedSerialDeployBackend:
    """Minimal byte-stream serial backend for testing non-SSH deployment execution."""

    def __init__(self) -> None:
        self._open = False
        self.written_lines: list[str] = []

    def open(self, port: str, baud_rate: int, timeout_seconds: float) -> None:
        del port, baud_rate, timeout_seconds
        self._open = True

    def close(self) -> None:
        self._open = False

    def is_open(self) -> bool:
        return self._open

    def write(self, data: bytes) -> None:
        text = data.decode("utf-8", errors="replace").strip()
        if text:
            self.written_lines.append(text)

    def read_available(self) -> bytes:
        return b"CORE-SW1#\n"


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
        assert len(INCIDENT_INVESTIGATION_STAGES) == 10
        assert len(NETWORK_DEPLOYMENT_STAGES) == 12
        assert inv_run.current_stage == "Intake"

        # Manifest guardrails: tool boundary, vendor matrix, intent matching, stage validation
        container.skill_runner.check_tool_allowed(
            "incident-investigation", "discovery_service.scan"
        )
        try:
            container.skill_runner.check_tool_allowed("incident-investigation", "arbitrary_shell")
            raise AssertionError("Expected AuthorizationError for unpermitted tool")
        except AuthorizationError:
            pass
        assert (
            container.skill_runner.check_vendor_supported("network-deployment", "cisco")
            == "wave_1"
        )
        try:
            container.skill_runner.check_vendor_supported("network-deployment", "aruba")
            raise AssertionError("Expected ValidationError for Wave 2 unimplemented vendor")
        except ValidationError:
            pass
        assert [
            m.id for m in container.skill_runner.match_skills_by_intent("deploy_camera_nvr_network")
        ] == ["network-deployment"]

        dep_run = container.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "lab_bundle.json"},
        )
        assert dep_run.total_stages == 12

        # Unknown stage is rejected cleanly
        try:
            container.skill_runner.advance_stage(
                skill_run_id=dep_run.id,
                stage_name="Bogus Stage",
            )
            raise AssertionError("Expected ValidationError for unknown stage")
        except ValidationError:
            pass

        # Entering Staged Deployment without an approved L2/L3 ticket is blocked
        try:
            container.skill_runner.advance_stage(
                skill_run_id=dep_run.id,
                stage_name="Staged Deployment",
                workflow_status=WorkflowStatus.RUNNING,
            )
            raise AssertionError("Expected ApprovalRequiredError before Staged Deployment")
        except ApprovalRequiredError:
            pass

        dep_run = container.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Human Approval",
            stage_outputs={"ready": True},
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )
        assert dep_run.status == "WAITING_APPROVAL"

        # Illegal transition (WAITING_APPROVAL -> COMPLETED) must not mutate SkillRunModel!
        try:
            container.skill_runner.advance_stage(
                skill_run_id=dep_run.id,
                stage_name="Handover",
                workflow_status=WorkflowStatus.COMPLETED,
            )
            raise AssertionError("Expected ConflictError on illegal workflow transition")
        except ConflictError:
            pass
        assert container.skill_runner.get_run(dep_run.id).status == "WAITING_APPROVAL"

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

        # Changing diff_hash invalidates old approval token AND persists invalidation to SQLite
        try:
            container.approval_service.verify_for_execution(
                approval_id=app_core.id,
                device_id=core.id,
                config_version_id=core_cfg.version_id,
                diff_hash="tampered_hash_9999",
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
            )
            raise AssertionError("Expected ApprovalInvalidatedError")
        except ApprovalInvalidatedError:
            pass

        persisted_approvals = {
            a.id: a for a in container.approval_service.list_approvals(proj.id)
        }
        assert persisted_approvals[app_core.id].status == ApprovalStatus.INVALIDATED
        assert persisted_approvals[app_core.id].invalidated_at is not None
        assert persisted_approvals[app_core.id].device_hostname == "CORE-SW1"
        assert persisted_approvals[app_core.id].config_version_number == 1
        assert persisted_approvals[app_core.id].diff_text is not None
        assert "Local device configuration change" in persisted_approvals[app_core.id].risk_summary
        # Rejected approval stays rejected even if checked against mismatched hash
        try:
            container.approval_service.verify_for_execution(
                approval_id=rej_ticket.id,
                device_id=core.id,
                config_version_id=core_cfg.version_id,
                diff_hash="tampered_hash_9999",
            )
            raise AssertionError("Expected ApprovalRequiredError for rejected approval")
        except ApprovalRequiredError:
            pass
        assert (
            container.approval_service.list_approvals(proj.id)[0].status
            == ApprovalStatus.REJECTED
        )

        # WebSocket redaction + WorkflowService -> EventBus + REST endpoints check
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
            approvals_json = client.get(f"/api/v1/projects/{proj.id}/approvals").json()
            assert len(approvals_json) == 3
            assert approvals_json[0]["risk_summary"]
            assert len(client.get(f"/api/v1/projects/{proj.id}/deployments").json()) == 3
            assert len(client.get(f"/api/v1/projects/{proj.id}/skill-runs").json()) == 2
            assert (
                client.get(f"/api/v1/projects/{proj.id}/skill-runs/{dep_run.id}").status_code
                == 200
            )
            tasks_resp = client.get(f"/api/v1/workflows/{dep_run.workflow_id}/tasks")
            assert tasks_resp.status_code == 200
            assert len(tasks_resp.json()) >= 2

            # Advance SkillRun via REST API once approved ticket exists
            adv_resp = client.post(
                f"/api/v1/projects/{proj.id}/skill-runs/{dep_run.id}/advance",
                json={
                    "stage_name": "Staged Deployment",
                    "stage_outputs": {"batch": "ok"},
                    "workflow_status": "RUNNING",
                },
            )
            assert adv_resp.status_code == 200
            assert adv_resp.json()["current_stage"] == "Staged Deployment"

            # Rejected approval via POST /deployments returns HTTP 403
            bad_dep_resp = client.post(
                f"/api/v1/projects/{proj.id}/deployments",
                json={
                    "project_id": proj.id,
                    "workflow_id": dep_run.workflow_id,
                    "primary_approval_id": rej_ticket.id,
                    "environment_mode": "lab",
                    "items": [
                        {
                            "task_id": "api-rej-1",
                            "device_id": core.id,
                            "config_version_id": core_cfg.version_id,
                            "approval_id": rej_ticket.id,
                            "idempotency_key": "idem-api-rej-1",
                            "connection_config": {
                                "transport_type": "ssh",
                                "host": "10.80.0.10",
                            },
                        }
                    ],
                },
            )
            assert bad_dep_resp.status_code == 403

            with client.websocket_connect(
                f"/api/v1/ws/events?project_id={proj.id}&replay=true"
            ) as ws:
                received = []
                for _ in range(40):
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


def test_phase8_security_isolation_l3_serial_and_redaction(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj_a = container.project_service.create_project(
            CreateProjectRequest(name="Project A", environment="lab")
        )
        proj_b = container.project_service.create_project(
            CreateProjectRequest(name="Project B", environment="lab")
        )
        dev_a = container.inventory_service.register_or_update_device(
            proj_a.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                management_ip="10.81.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        bp_a = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj_a.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.81.10.0/24")],
                devices=[
                    DeviceRolePlan(hostname="CORE-SW1", vendor="cisco", role=DeviceRole.CORE)
                ],
            )
        )
        cfg_a = container.config_engine.render_and_version(
            project_id=proj_a.id,
            device_id=dev_a.id,
            blueprint=bp_a,
            allow_unreconciled=True,
        )

        secret_val = "SuperSecretDeployKey#2026"
        container.redactor.register_secret(secret_val)
        run_a = container.skill_runner.start_skill_run(
            project_id=proj_a.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": f"enable secret {secret_val}"},
        )
        with session_scope(container.session_factory) as db:
            run_row = db.get(SkillRunModel, run_a.id)
            assert run_row is not None
            assert secret_val not in run_row.inputs_json
            assert REDACTED_TOKEN in run_row.inputs_json

        # Cross-project config_version_id is rejected
        wf_b = container.workflow_service.create_workflow(
            project_id=proj_b.id, workflow_type="network-deployment"
        )
        try:
            container.approval_service.request_approval(
                proj_b.id,
                CreateApprovalRequest(
                    workflow_id=wf_b.id,
                    config_version_id=cfg_a.version_id,
                    approval_level=ApprovalLevel.L2,
                    diff_hash=cfg_a.diff_hash,
                ),
            )
            raise AssertionError("Expected NotFoundError for cross-project config_version_id")
        except NotFoundError:
            pass

        # Unbound approval (device_id=None) cannot authorize verify_for_execution
        unbound = container.approval_service.request_approval(
            proj_a.id,
            CreateApprovalRequest(
                workflow_id=run_a.workflow_id,
                device_id=None,
                config_version_id=cfg_a.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg_a.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=proj_a.id,
            approval_id=unbound.id,
            action=ApprovalDecisionAction.APPROVE,
        )
        try:
            container.approval_service.verify_for_execution(
                approval_id=unbound.id,
                device_id=dev_a.id,
                config_version_id=cfg_a.version_id,
                diff_hash=cfg_a.diff_hash,
                project_id=proj_a.id,
                workflow_id=run_a.workflow_id,
            )
            raise AssertionError("Expected ValidationError for device-unbound approval")
        except ValidationError:
            pass

        # Pending approval + decide with wrong expected_diff_hash persists INVALIDATED in SQLite
        stale_pending = container.approval_service.request_approval(
            proj_a.id,
            CreateApprovalRequest(
                workflow_id=run_a.workflow_id,
                device_id=dev_a.id,
                config_version_id=cfg_a.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg_a.diff_hash,
            ),
        )
        try:
            container.approval_service.decide(
                project_id=proj_a.id,
                approval_id=stale_pending.id,
                action=ApprovalDecisionAction.APPROVE,
                expected_diff_hash="stale_old_hash_0000",
            )
            raise AssertionError("Expected ApprovalInvalidatedError on stale hash approve")
        except ApprovalInvalidatedError:
            pass
        assert (
            next(
                a
                for a in container.approval_service.list_approvals(proj_a.id)
                if a.id == stale_pending.id
            ).status
            == ApprovalStatus.INVALIDATED
        )

        # Re-rendering changed config invalidates pending approvals too
        pending_for_rerender = container.approval_service.request_approval(
            proj_a.id,
            CreateApprovalRequest(
                workflow_id=run_a.workflow_id,
                device_id=dev_a.id,
                config_version_id=cfg_a.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg_a.diff_hash,
            ),
        )
        cfg_a_v2 = container.config_engine.render_and_version(
            project_id=proj_a.id,
            device_id=dev_a.id,
            blueprint=bp_a,
            current_config="hostname OLD-NAME\n",
            allow_unreconciled=True,
        )
        assert (
            next(
                a
                for a in container.approval_service.list_approvals(proj_a.id)
                if a.id == pending_for_rerender.id
            ).status
            == ApprovalStatus.INVALIDATED
        )

        # L2 approval cannot execute WAN_CHANGE (requires L3)
        l2_ticket = container.approval_service.request_approval(
            proj_a.id,
            CreateApprovalRequest(
                workflow_id=run_a.workflow_id,
                device_id=dev_a.id,
                config_version_id=cfg_a_v2.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg_a_v2.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=proj_a.id,
            approval_id=l2_ticket.id,
            action=ApprovalDecisionAction.APPROVE,
        )
        try:
            container.deployment_engine.execute_deployment(
                DeploymentExecutionRequest(
                    project_id=proj_a.id,
                    workflow_id=run_a.workflow_id,
                    primary_approval_id=l2_ticket.id,
                    items=[
                        DeploymentDevicePlanItem(
                            task_id="wan-l3-check",
                            device_id=dev_a.id,
                            config_version_id=cfg_a_v2.version_id,
                            approval_id=l2_ticket.id,
                            action_category=ActionCategory.WAN_CHANGE,
                            idempotency_key="idem-wan-l3",
                            connection_config=ConnectionConfig(
                                transport_type=TransportType.SSH, host="10.81.0.10"
                            ),
                        )
                    ],
                )
            )
            raise AssertionError("Expected ApprovalRequiredError for L2 executing WAN_CHANGE")
        except ApprovalRequiredError:
            pass

        # Deployment failure exception secrets are scrubbed from DB steps & tasks
        fail_backend = ScriptedDeploySshBackend(
            fail_config_on_host="10.81.0.10", error_secret=secret_val
        )
        fail_res = container.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj_a.id,
                workflow_id=run_a.workflow_id,
                primary_approval_id=l2_ticket.id,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="fail-redact-task",
                        device_id=dev_a.id,
                        config_version_id=cfg_a_v2.version_id,
                        approval_id=l2_ticket.id,
                        idempotency_key="idem-fail-redact",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.81.0.10"
                        ),
                    )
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
        assert fail_res.status == "FAILED"
        assert secret_val not in fail_res.steps[0].result_summary
        assert REDACTED_TOKEN in fail_res.steps[0].result_summary
        with session_scope(container.session_factory) as db:
            step_row = db.get(DeploymentStepModel, fail_res.steps[0].id)
            task_row = db.get(WorkflowTaskModel, "fail-redact-task")
            assert step_row is not None and secret_val not in step_row.result_summary
            assert task_row is not None and task_row.error_message is not None
            assert secret_val not in task_row.error_message

        # Non-SSH transport deployment (SerialTransport) succeeds through identical policy gate
        serial_backend = ScriptedSerialDeployBackend()
        serial_res = container.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj_a.id,
                workflow_id=run_a.workflow_id,
                primary_approval_id=l2_ticket.id,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="serial-deploy-task",
                        device_id=dev_a.id,
                        config_version_id=cfg_a_v2.version_id,
                        approval_id=l2_ticket.id,
                        idempotency_key="idem-serial-deploy-1",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SERIAL, serial_port="COM4"
                        ),
                    )
                ],
            ),
            transport_factory=lambda cfg: SerialTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=serial_backend,
                sleep_fn=lambda _: None,
            ),
        )
        assert serial_res.status == "COMPLETED"
        assert serial_res.steps[0].status == "COMPLETED"
        assert len(serial_backend.written_lines) > 0
    finally:
        container.shutdown()


def test_phase8_crash_and_restart_recovery_two_containers(
    tmp_runtime_settings: NEASettings,
) -> None:
    container1 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container1.startup()
    try:
        proj = container1.project_service.create_project(
            CreateProjectRequest(name="Restart Recovery Lab", environment="lab")
        )
        dev1 = container1.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                management_ip="10.82.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        dev2 = container1.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="GW-EDGE",
                vendor="mikrotik",
                management_ip="10.82.0.1",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        bp = container1.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.82.10.0/24")],
                devices=[
                    DeviceRolePlan(hostname="CORE-SW1", vendor="cisco", role=DeviceRole.CORE),
                    DeviceRolePlan(hostname="GW-EDGE", vendor="mikrotik", role=DeviceRole.ROUTER),
                ],
            )
        )
        cfg1 = container1.config_engine.render_and_version(
            project_id=proj.id, device_id=dev1.id, blueprint=bp, allow_unreconciled=True
        )
        cfg2 = container1.config_engine.render_and_version(
            project_id=proj.id, device_id=dev2.id, blueprint=bp, allow_unreconciled=True
        )

        # Workflow A: paused in WAITING_APPROVAL with a pending approval ticket
        wait_run = container1.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "wait.json"},
        )
        wait_run = container1.skill_runner.advance_stage(
            skill_run_id=wait_run.id,
            stage_name="Human Approval",
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )
        pending_app = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=wait_run.workflow_id,
                device_id=dev1.id,
                config_version_id=cfg1.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg1.diff_hash,
            ),
        )

        # Workflow B: simulate mid-deployment crash (task 1 COMPLETED, task 2 RUNNING, dep RUNNING)
        dep_run = container1.skill_runner.start_skill_run(
            project_id=proj.id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "crash.json"},
        )
        app1 = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=dev1.id,
                config_version_id=cfg1.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg1.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=app1.id, action=ApprovalDecisionAction.APPROVE
        )
        app2 = container1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=dep_run.workflow_id,
                device_id=dev2.id,
                config_version_id=cfg2.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg2.diff_hash,
            ),
        )
        container1.approval_service.decide(
            project_id=proj.id, approval_id=app2.id, action=ApprovalDecisionAction.APPROVE
        )

        crashed_dep_id = str(uuid.uuid4())
        with session_scope(container1.session_factory) as db:
            db.add(
                DeploymentModel(
                    id=crashed_dep_id,
                    project_id=proj.id,
                    workflow_id=dep_run.workflow_id,
                    approval_id=app1.id,
                    status="RUNNING",
                )
            )
            db.add(
                WorkflowTaskModel(
                    id="crash-t1",
                    workflow_id=dep_run.workflow_id,
                    device_id=dev1.id,
                    name=f"Deploy {dev1.id}",
                    status="COMPLETED",
                    depends_on_json="[]",
                    idempotency_key="idem-crash-1",
                )
            )
            db.add(
                WorkflowTaskModel(
                    id="crash-t2",
                    workflow_id=dep_run.workflow_id,
                    device_id=dev2.id,
                    name=f"Deploy {dev2.id}",
                    status="RUNNING",
                    depends_on_json=json.dumps(["crash-t1"]),
                    idempotency_key="idem-crash-2",
                )
            )
    finally:
        container1.shutdown()

    # Boot fresh Container 2 against same SQLite DB
    container2 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container2.startup()
    try:
        recovered_ids = {w.id for w in container2.recovered_workflows}
        assert wait_run.workflow_id in recovered_ids
        assert any(
            d.id == crashed_dep_id and d.status == "INTERRUPTED"
            for d in container2.interrupted_deployments
        )

        # Pending approval survives restart intact with hydrated diff_text
        reloaded_approvals = {
            a.id: a for a in container2.approval_service.list_approvals(proj.id)
        }
        assert reloaded_approvals[pending_app.id].status == ApprovalStatus.PENDING
        assert reloaded_approvals[pending_app.id].diff_hash == cfg1.diff_hash
        assert reloaded_approvals[pending_app.id].diff_text is not None

        # Interrupted deployment sets workflow & task 2 to BLOCKED while keeping task 1 COMPLETED
        assert container2.workflow_service.get_workflow(dep_run.workflow_id).status == "BLOCKED"
        tasks_by_id = {
            t.id: t for t in container2.workflow_service.list_tasks(dep_run.workflow_id)
        }
        assert tasks_by_id["crash-t1"].status == "COMPLETED"
        assert tasks_by_id["crash-t2"].status == "BLOCKED"

        # Resuming deployment skips already-completed task 1 via idempotency key
        resume_backend = ScriptedDeploySshBackend()
        resumed = container2.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=app1.id,
                items=[
                    DeploymentDevicePlanItem(
                        task_id="resume-t1",
                        device_id=dev1.id,
                        config_version_id=cfg1.version_id,
                        approval_id=app1.id,
                        idempotency_key="idem-crash-1",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.82.0.10"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id="resume-t2",
                        device_id=dev2.id,
                        config_version_id=cfg2.version_id,
                        approval_id=app2.id,
                        depends_on_task_ids=["resume-t1"],
                        idempotency_key="idem-crash-2",
                        connection_config=ConnectionConfig(
                            transport_type=TransportType.SSH, host="10.82.0.1"
                        ),
                    ),
                ],
            ),
            transport_factory=lambda cfg: SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=resume_backend,
                sleep_fn=lambda _: None,
            ),
        )
        assert resumed.status == "COMPLETED"
        assert [s.status for s in resumed.steps] == ["SKIPPED_IDEMPOTENT", "COMPLETED"]
        assert [host for host, _ in resume_backend.applied_batches] == ["10.82.0.1"]

        # WorkflowService -> EventBus emits workflow.transitioned on WebSocket
        container2.workflow_service.transition_workflow(
            workflow_id=wait_run.workflow_id,
            target_status=WorkflowStatus.RUNNING,
            reason="Resumed after review",
        )
        with TestClient(create_app(container=container2)) as client:
            with client.websocket_connect(
                f"/api/v1/ws/events?project_id={proj.id}&replay=true"
            ) as ws:
                evts = [ws.receive_json() for _ in range(5)]
                assert any(e.get("event_type") == "workflow.transitioned" for e in evts)
    finally:
        container2.shutdown()

"""Phase 14 tests: 11-threat Security Audit, 8 Recovery scenarios, Performance, and Stage A-J."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import update
from starlette.websockets import WebSocketDisconnect

from ai.knowledge import KnowledgeStatus
from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import ApprovalDecisionAction, ApprovalStatus, CreateApprovalRequest
from core.event_bus.bus import EventSeverity, LiveEvent
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    ConnectionError,
    NotFoundError,
    ValidationError,
)
from core.workflow.engine import WorkflowStatus
from database.models.entities import (
    DeploymentModel,
    DeploymentStepModel,
    WorkflowModel,
)
from database.session import session_scope
from documentation.service import DocumentationFormat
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
from network.recovery.models import RollbackEligibilityRequest
from network.requirements.models import ConfirmationStatus, ConfirmRequirementRequest
from network.validation.models import (
    ValidationCheckSpec,
    ValidationGroup,
    ValidationRunRequest,
    ValidationStatus,
    ValidationTargetSpec,
)
from sdk.python import NEAClient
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
        valid_secret: str | None = None,
        disconnect_on_command: str | None = None,
        fail_hosts: set[str] | None = None,
    ) -> None:
        self._host_outputs = host_outputs
        self._valid_secret = valid_secret
        self._disconnect_on_command = disconnect_on_command
        self._fail_hosts = fail_hosts or set()
        self._active_host = ""
        self._connected = False
        self.applied: dict[str, list[str]] = {}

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
        _ = (port, username, enable_secret, device_type, timeout_seconds)
        if self._valid_secret is not None and secret != self._valid_secret:
            raise ConnectionError("Invalid mock SSH secret")
        if host not in self._host_outputs:
            raise ConnectionError(f"Unreachable host: {host}")
        self._active_host = host
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        _ = timeout_seconds
        if not self._connected:
            raise ConnectionError("SSH disconnected")
        if self._disconnect_on_command and self._disconnect_on_command in command.lower():
            self._connected = False
            raise ConnectionError("Simulated mid-session link drop")
        table = self._host_outputs.get(self._active_host, {})
        for key, value in table.items():
            if key.lower() in command.lower():
                return value
        return ""

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        _ = timeout_seconds
        if self._active_host in self._fail_hosts:
            raise ConnectionError(f"Simulated deploy interruption on {self._active_host}")
        self.applied.setdefault(self._active_host, []).extend(commands)
        return "\n".join("ok" for _ in commands)


def _wave1_mock_outputs() -> dict[str, dict[str, str]]:
    return {
        "10.140.0.10": {
            "show version": (
                "Cisco IOS XE Software, Version 17.9.4a\n"
                "CORE-SW14 uptime is 5 days\n"
                "Processor board ID SN-P14-CISCO\n"
                "Model Number: C9300-48P\n"
            ),
            "show ip interface brief": "Vlan10 10.140.0.10 YES NVRAM up up\n",
            "show vlan brief": (
                "10 MGMT active Gi1/0/1\n"
                "20 CAMERA active Gi1/0/2\n"
                "21 NVR active Gi1/0/3\n"
            ),
            "show cdp neighbors detail": (
                "-------------------------\n"
                "Device ID: GW-MT14\n"
                "IP address: 10.140.0.1\n"
                "Platform: MikroTik RB5009,\n"
                "Interface: Gi1/0/48, Port ID (outgoing port): ether1\n"
            ),
            "show lldp neighbors detail": "",
            "show running-config": "hostname CORE-SW14\nvlan 10\n name MGMT\n",
        },
        "10.140.0.1": {
            "/system/resource/print": (
                "platform: MikroTik\n"
                "version: 7.15.2 (stable)\n"
                "board-name: RB5009UG+S+\n"
                "architecture-name: arm64\n"
                "uptime: 2d4h\n"
            ),
            "/system/identity/print": "name: GW-MT14\n",
            "/system/routerboard/print": "model: RB5009UG+S+\nserial-number: SN-P14-MT\n",
            "/ip/address/print detail": "0 address=10.140.0.1/24 interface=ether1\n",
            "/interface/print detail": (
                "0 R name=ether1 mac-address=48:A9:8A:14:00:01\n"
                "1 R name=ether2 mac-address=48:A9:8A:14:00:02\n"
            ),
            "/interface/vlan/print detail": "0 R name=vlan10 vlan-id=10 interface=ether1\n",
            "/ip/neighbor/print detail": (
                "0 interface=ether2 address=10.140.0.2 identity=FW-FG14 "
                "mac-address=00:09:0F:14:00:02\n"
            ),
            "/export terse": "/system identity set name=GW-MT14\n",
        },
        "10.140.0.2": {
            "get system status": (
                "Version: FortiGate-60F v7.4.3,build2573 (GA)\n"
                "Serial-Number: FGT60F14P00001\n"
                "Hostname: FW-FG14\n"
            ),
            "get system interface": "== [ port1 ]\nname: port1 ip: 10.140.0.2 255.255.255.0\n",
            "get system lldp neighbor-summary": "",
            "show full-configuration": "config system global\n set hostname FW-FG14\nend\n",
        },
    }


@pytest.mark.security
@pytest.mark.integration
def test_phase14_security_audit_11_threats(tmp_path: Path) -> None:
    """Audit all 11 NEA security threat categories in one cohesive security suite."""
    settings = NEASettings(
        env="test",
        runtime_dir=tmp_path / "sec_runtime",
        database_url=f"sqlite:///{(tmp_path / 'sec_runtime' / 'sec.db').as_posix()}",
        internal_api_token=SecretStr("p14-strict-bearer-token"),
    )
    container = AppContainer(settings, credential_backend=InMemoryCredentialBackend())
    container.startup()
    try:
        secret_ssh = "P14SshTopSecret!99"
        secret_pppoe = "P14PppoeSecret!99"
        container.redactor.register_secret(secret_ssh)
        container.redactor.register_secret(secret_pppoe)
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="p14-wan",
                scope="wan",
                secret_value=SecretStr(secret_pppoe),
                username_hint="isp-user",
            )
        )

        p1 = container.project_service.create_project(
            CreateProjectRequest(name="P14 Sec Alpha", environment="production")
        )
        p2 = container.project_service.create_project(
            CreateProjectRequest(name="P14 Sec Beta", environment="lab")
        )
        dev1 = container.inventory_service.register_or_update_device(
            p1.id,
            DeviceRegistrationRequest(
                hostname="SW-SEC1",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.141.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        # 1 & 10: Redaction in imported docs, transcripts, logs, and live WS bus
        imp, _ = container.requirement_service.import_file(
            project_id=p1.id,
            filename="specs.txt",
            raw_bytes=f"enable secret {secret_ssh}\npppoe_password={secret_pppoe}\n".encode(),
        )
        assert secret_ssh not in imp.extracted_text and secret_pppoe not in imp.extracted_text
        container.event_bus.publish(
            LiveEvent(
                project_id=p1.id,
                event_type="sec.check",
                severity=EventSeverity.WARNING,
                payload={"ssh": secret_ssh, "pppoe": secret_pppoe},
            )
        )
        recent = container.event_bus.recent_events(project_id=p1.id, limit=5)
        assert secret_ssh not in json.dumps([e.model_dump(mode="json") for e in recent])

        # Config + approval invalidation (threats 2, 4, 5)
        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=p1.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.141.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="SW-SEC1",
                        vendor="cisco",
                        role=DeviceRole.CORE,
                        management_ip="10.141.0.10",
                    )
                ],
            )
        )
        cfg1 = container.config_engine.render_and_version(
            project_id=p1.id, device_id=dev1.id, blueprint=bp, allow_unreconciled=True
        )
        wf = container.workflow_service.create_workflow(
            project_id=p1.id, workflow_type="network-deployment", current_stage="Human Approval"
        )
        # 2: Deployment without approval blocked
        with pytest.raises(ApprovalRequiredError):
            container.deployment_engine.execute_deployment(
                DeploymentExecutionRequest(
                    project_id=p1.id,
                    workflow_id=wf.id,
                    primary_approval_id="missing",
                    environment_mode=EnvironmentMode.PRODUCTION,
                    items=[
                        DeploymentDevicePlanItem(
                            device_id=dev1.id,
                            config_version_id=cfg1.version_id,
                            approval_id=None,
                            idempotency_key="p14-no-appr",
                            connection_config=ConnectionConfig(
                                host="10.141.0.10", transport_type=TransportType.SSH, username="ops"
                            ),
                        )
                    ],
                )
            )
        # 4 & 5: Valid L3 approval invalidated when config re-renders (v2)
        t_v1 = container.approval_service.request_approval(
            p1.id,
            CreateApprovalRequest(
                workflow_id=wf.id,
                device_id=dev1.id,
                config_version_id=cfg1.version_id,
                approval_level=ApprovalLevel.L3,
                diff_hash=cfg1.diff_hash,
            ),
        )
        container.approval_service.decide(
            project_id=p1.id,
            approval_id=t_v1.id,
            action=ApprovalDecisionAction.APPROVE,
            actor="sec-lead",
            expected_diff_hash=cfg1.diff_hash,
        )
        bp2 = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=p1.id,
                vlans=[
                    VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.141.10.0/24"),
                    VlanPlanSpec(vlan_id=20, name="VOICE", cidr="10.141.20.0/24"),
                ],
                devices=[
                    DeviceRolePlan(
                        hostname="SW-SEC1",
                        vendor="cisco",
                        role=DeviceRole.CORE,
                        management_ip="10.141.0.10",
                    )
                ],
            )
        )
        container.config_engine.render_and_version(
            project_id=p1.id, device_id=dev1.id, blueprint=bp2, allow_unreconciled=True
        )
        with pytest.raises(ApprovalInvalidatedError):
            container.approval_service.verify_for_execution(
                project_id=p1.id,
                approval_id=t_v1.id,
                device_id=dev1.id,
                config_version_id=cfg1.version_id,
                diff_hash=cfg1.diff_hash,
            )

        # 3 & 6 & 9: AI tool cross-project & forbidden MCP/AI bypass blocked
        with pytest.raises(AuthorizationError):
            container.ai_tool_registry.invoke(
                tool_name="list_devices",
                bound_project_id=p2.id,
                arguments={"project_id": p1.id},
            )
        with pytest.raises(AuthorizationError):
            container.ai_tool_registry.invoke(
                tool_name="bypass_approval", bound_project_id=p1.id, arguments={}
            )

        # 11: Exported doc passes ExportRedactionGuard with zero secret leak
        exp = container.documentation_service.export_document(
            project_id=p1.id, export_format=DocumentationFormat.JSON
        )
        assert exp.redaction_verified is True
        raw_json = Path(exp.file_path).read_text(encoding="utf-8")
        assert secret_ssh not in raw_json and secret_pppoe not in raw_json

        # 6, 7, 8: REST Bearer auth, WS 1008, cross-project download 404, path traversal blocked
        app = create_app(settings, container=container)
        with TestClient(app) as client:
            assert client.get(f"/api/v1/projects/{p1.id}").status_code == 401
            headers = {"Authorization": "Bearer p14-strict-bearer-token"}
            assert client.get(f"/api/v1/projects/{p1.id}", headers=headers).status_code == 200
            with pytest.raises(WebSocketDisconnect) as ws_exc:
                with client.websocket_connect("/api/v1/ws/events?token=invalid"):
                    pass
            assert ws_exc.value.code == 1008
            assert (
                client.get(
                    f"/api/v1/projects/{p2.id}/documentation/exports/{exp.id}/download",
                    headers=headers,
                ).status_code
                == 404
            )
            assert (
                client.get(
                    f"/api/v1/projects/{p1.id}/documentation/exports/..%2Fnea.db/download",
                    headers=headers,
                ).status_code
                == 404
            )

        with pytest.raises((ValidationError, NotFoundError)):
            container.documentation_service.resolve_download_path(
                project_id=p2.id, export_id=exp.id
            )
    finally:
        container.shutdown()


@pytest.mark.integration
def test_phase14_recovery_audit_8_scenarios(tmp_runtime_settings: NEASettings) -> None:
    """Verify all 8 Recovery Audit scenarios including corrupt checkpoint_json recovery."""
    c1 = AppContainer(tmp_runtime_settings, credential_backend=InMemoryCredentialBackend())
    c1.startup()
    try:
        proj = c1.project_service.create_project(
            CreateProjectRequest(name="P14 Recovery Site", environment="lab")
        )
        dev1 = c1.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="REC-SW1",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.142.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        dev2 = c1.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="REC-SW2",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.142.0.11",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        # 2: DB backup integrity check
        db_bak = c1.project_service.backup_database(
            tmp_runtime_settings.backups_dir / "p14_db_snapshot.db"
        )
        assert db_bak.exists() and db_bak.stat().st_size > 0

        # 5: Simulated mid-session SSH transport drop closes session cleanly
        drop_backend = _Wave1MockSshBackend(
            host_outputs=_wave1_mock_outputs() | {"10.142.0.10": {"show version": "Cisco IOS XE"}},
            disconnect_on_command="drop_trigger",
        )
        drop_transport = SshTransport(
            ConnectionConfig(
                host="10.142.0.10",
                transport_type=TransportType.SSH,
                username="ops",
                retry_policy=RetryPolicy(max_attempts=1, initial_delay_seconds=0.0),
            ),
            backend=drop_backend,
            sleep_fn=lambda _: None,
        )
        sess = c1.session_manager.open_session(
            device_id=dev1.id,
            project_id=proj.id,
            config=drop_transport.config,
            transport=drop_transport,
        )
        with pytest.raises(ConnectionError):
            c1.session_manager.execute(sess.session_id, "show drop_trigger")
        c1.session_manager.close_session(sess.session_id)

        # 6: Partial DAG failure blocks downstream device
        bp = c1.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.142.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="REC-SW1",
                        vendor="cisco",
                        role=DeviceRole.CORE,
                        management_ip="10.142.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="REC-SW2",
                        vendor="cisco",
                        role=DeviceRole.ACCESS,
                        management_ip="10.142.0.11",
                    ),
                ],
            )
        )
        cfg1 = c1.config_engine.render_and_version(
            project_id=proj.id, device_id=dev1.id, blueprint=bp, allow_unreconciled=True
        )
        cfg2 = c1.config_engine.render_and_version(
            project_id=proj.id, device_id=dev2.id, blueprint=bp, allow_unreconciled=True
        )
        wf = c1.workflow_service.create_workflow(
            project_id=proj.id,
            workflow_type="network-deployment",
            current_stage="Human Approval",
            checkpoint={"step": 8},
        )
        t1 = c1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=wf.id,
                device_id=dev1.id,
                config_version_id=cfg1.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg1.diff_hash,
            ),
        )
        t2 = c1.approval_service.request_approval(
            proj.id,
            CreateApprovalRequest(
                workflow_id=wf.id,
                device_id=dev2.id,
                config_version_id=cfg2.version_id,
                approval_level=ApprovalLevel.L2,
                diff_hash=cfg2.diff_hash,
            ),
        )
        c1.approval_service.decide(
            project_id=proj.id,
            approval_id=t1.id,
            action=ApprovalDecisionAction.APPROVE,
            expected_diff_hash=cfg1.diff_hash,
        )
        c1.approval_service.decide(
            project_id=proj.id,
            approval_id=t2.id,
            action=ApprovalDecisionAction.APPROVE,
            expected_diff_hash=cfg2.diff_hash,
        )
        fail_backend = _Wave1MockSshBackend(
            host_outputs={"10.142.0.10": {}, "10.142.0.11": {}},
            fail_hosts={"10.142.0.10"},
        )

        def _fail_ssh(cfg: ConnectionConfig) -> SshTransport:
            return SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=fail_backend,
                sleep_fn=lambda _: None,
            )

        task1_id = str(uuid.uuid4())
        task2_id = str(uuid.uuid4())
        partial_res = c1.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=proj.id,
                workflow_id=wf.id,
                primary_approval_id=t1.id,
                items=[
                    DeploymentDevicePlanItem(
                        task_id=task1_id,
                        device_id=dev1.id,
                        config_version_id=cfg1.version_id,
                        approval_id=t1.id,
                        idempotency_key="p14-dag-1",
                        connection_config=ConnectionConfig(
                            host="10.142.0.10", transport_type=TransportType.SSH, username="ops"
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        task_id=task2_id,
                        device_id=dev2.id,
                        config_version_id=cfg2.version_id,
                        approval_id=t2.id,
                        depends_on_task_ids=[task1_id],
                        idempotency_key="p14-dag-2",
                        connection_config=ConnectionConfig(
                            host="10.142.0.11", transport_type=TransportType.SSH, username="ops"
                        ),
                    ),
                ],
            ),
            transport_factory=_fail_ssh,
        )
        statuses = {s.device_id: s.status for s in partial_res.steps}
        assert statuses[dev1.id] == "FAILED"
        assert statuses[dev2.id] == "BLOCKED"

        # 7: Backup SHA-256 tamper detected + Manual Recovery Guide returned
        bkp = c1.config_engine.store_backup(
            project_id=proj.id, device_id=dev1.id, content="hostname REC-SW1\n"
        )
        Path(bkp.storage_path).write_text("CORRUPTED!", encoding="utf-8")
        elig = c1.recovery_manager.check_rollback_eligibility(
            RollbackEligibilityRequest(
                project_id=proj.id,
                device_id=dev1.id,
                backup_id=bkp.id,
                has_out_of_band_access=False,
                management_reachable=False,
                affects_management_plane=True,
            )
        )
        assert elig.eligible is False
        assert elig.checks["backup_integrity_valid"] is False
        assert elig.manual_recovery_guide is not None

        # 4 & 8: Inject IN_PROGRESS deployment row & corrupt checkpoint_json to test restart
        wf_corrupt = c1.workflow_service.create_workflow(
            project_id=proj.id,
            workflow_type="incident-investigation",
            current_stage="Adaptive Investigation",
            checkpoint={"probe": "vlan"},
        )
        c1.workflow_service.transition_workflow(
            workflow_id=wf_corrupt.id, target_status=WorkflowStatus.RUNNING, reason="running"
        )
        with session_scope(c1.session_factory) as db:
            db.execute(
                update(WorkflowModel)
                .where(WorkflowModel.id == wf_corrupt.id)
                .values(checkpoint_json="{not-valid-json!!!")
            )
            dep_id = str(uuid.uuid4())
            db.add(
                DeploymentModel(
                    id=dep_id,
                    project_id=proj.id,
                    workflow_id=wf.id,
                    approval_id=t1.id,
                    status="RUNNING",
                )
            )
            db.flush()
            db.add(
                DeploymentStepModel(
                    id=str(uuid.uuid4()),
                    deployment_id=dep_id,
                    device_id=dev1.id,
                    sequence_order=0,
                    status="IN_PROGRESS",
                    result_summary="In-flight before crash",
                )
            )
    finally:
        c1.shutdown()

    # 1, 3, 4, 8: Second container recovers workflows, interrupted deploy, & corrupt checkpoint
    c2 = AppContainer(tmp_runtime_settings, credential_backend=InMemoryCredentialBackend())
    c2.startup()
    try:
        assert len(c2.recovered_workflows) >= 1
        assert len(c2.interrupted_deployments) >= 1
        assert c2.interrupted_deployments[0].status == "INTERRUPTED"
        detail = c2.workflow_service.get_workflow(wf_corrupt.id)
        assert detail.checkpoint.get("_corrupt_checkpoint") is True
        assert detail.current_stage == "Adaptive Investigation"
    finally:
        c2.shutdown()


@pytest.mark.integration
def test_phase14_performance_and_resource_bounds(tmp_runtime_settings: NEASettings) -> None:
    """Verify 25-device project planning/topology/config latency and safety bounds."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        started = time.monotonic()
        proj = container.project_service.create_project(
            CreateProjectRequest(name="P14 Perf 25-Dev Campus", environment="lab")
        )
        device_plans: list[DeviceRolePlan] = []
        reg_ids: list[str] = []
        for idx in range(1, 26):
            ip = f"10.145.0.{idx}"
            hostname = f"SW-PERF-{idx:02d}"
            reg = container.inventory_service.register_or_update_device(
                proj.id,
                DeviceRegistrationRequest(
                    hostname=hostname,
                    vendor="cisco",
                    model="C9300-48P",
                    os_version="17.9.4a",
                    management_ip=ip,
                    role="access" if idx > 2 else "core",
                    discovery_state=DiscoveryState.AUTHENTICATED,
                ),
            )
            reg_ids.append(reg.id)
            device_plans.append(
                DeviceRolePlan(
                    hostname=hostname,
                    vendor="cisco",
                    model="C9300-48P",
                    role=DeviceRole.ACCESS if idx > 2 else DeviceRole.CORE,
                    management_ip=ip,
                )
            )

        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[
                    VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.145.10.0/24"),
                    VlanPlanSpec(vlan_id=20, name="STAFF", cidr="10.145.20.0/24"),
                ],
                devices=device_plans,
            )
        )
        reconciliation = container.reconciliation_engine.reconcile(bp)
        for drift in reconciliation.drifts:
            container.reconciliation_engine.resolve_drift(
                project_id=proj.id,
                drift_id=drift.id,
                resolution_status=DriftResolutionStatus.ACCEPTED_UPDATE,
            )
        first_cfg = container.config_engine.render_and_version(
            project_id=proj.id, device_id=reg_ids[0], blueprint=bp
        )
        elapsed = time.monotonic() - started
        assert len(container.inventory_service.list_devices(proj.id)) == 25
        assert first_cfg.preflight_passed is True
        assert elapsed < 15.0

        # Discovery depth & connection budget cap + workflow cancellation
        cap_backend = _Wave1MockSshBackend(host_outputs=_wave1_mock_outputs())
        disc = container.discovery_engine.run_discovery(
            DiscoveryRequest(
                project_id=proj.id,
                seeds=[
                    DiscoverySeed(
                        hostname="CORE-SW14",
                        transport_type=TransportType.SSH,
                        host="10.140.0.10",
                        vendor_hint="cisco",
                    )
                ],
                max_depth=1,
                network_scope_cidrs=["10.140.0.0/16"],
                connection_budget=1,
            ),
            transport_factory=lambda cfg: SshTransport(
                cfg.model_copy(
                    update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
                ),
                backend=cap_backend,
                sleep_fn=lambda _: None,
            ),
        )
        assert disc.connections_attempted <= 1

        wf = container.workflow_service.create_workflow(
            project_id=proj.id, workflow_type="incident-investigation", current_stage="Intake"
        )
        cancelled = container.workflow_service.transition_workflow(
            workflow_id=wf.id, target_status=WorkflowStatus.CANCELLED, reason="operator cancel"
        )
        assert cancelled.status == WorkflowStatus.CANCELLED.value
    finally:
        container.shutdown()


@pytest.mark.integration
def test_phase14_final_e2e_stage_a_to_j_acceptance(tmp_path: Path) -> None:
    """Full Stage A-J E2E scenario across Wave 1 mock SSH, REST, SDK, Chat, MCP, and Knowledge."""
    runtime_dir = tmp_path / "e2e_runtime"
    db_file = runtime_dir / "nea_e2e.db"
    settings = NEASettings(
        env="test",
        runtime_dir=runtime_dir,
        database_url=f"sqlite:///{db_file.as_posix()}",
    )
    ssh_secret = "E2ESshSecret!14"
    pppoe_secret = "E2EPppoeSecret!14"
    backend = _Wave1MockSshBackend(
        host_outputs=_wave1_mock_outputs(),
        valid_secret=ssh_secret,
    )

    def _make_ssh(cfg: ConnectionConfig) -> SshTransport:
        return SshTransport(
            cfg.model_copy(
                update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
            ),
            backend=backend,
            sleep_fn=lambda _: None,
        )

    shared_vault = InMemoryCredentialBackend()
    c1 = AppContainer(settings, credential_backend=shared_vault)
    c1.startup()
    try:
        c1.redactor.register_secret(ssh_secret)
        c1.redactor.register_secret(pppoe_secret)
        c1.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="e2e-ssh",
                scope="device",
                secret_value=SecretStr(ssh_secret),
                username_hint="netops",
            )
        )
        c1.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="e2e-wan",
                scope="wan",
                secret_value=SecretStr(pppoe_secret),
                username_hint="ftth-e2e",
            )
        )

        # Stage A: Import requirements & create project via REST + Python SDK
        app = create_app(settings, container=c1)
        with TestClient(app) as http_client:
            with NEAClient(base_url="http://testserver", client=http_client) as sdk:
                proj = sdk.create_project(name="Final E2E Stage A-J", environment="production")
                project_id = proj["id"]
                imported = sdk.import_requirements(
                    project_id,
                    filename="e2e_spec.txt",
                    content_text=(
                        f"enable secret {ssh_secret}\n"
                        f"pppoe_password={pppoe_secret}\n"
                        "Device CORE-SW14 vendor cisco model C9300-48P ip 10.140.0.10\n"
                        "Device GW-MT14 vendor mikrotik model RB5009UG+S+ ip 10.140.0.1\n"
                        "Device FW-FG14 vendor fortinet model FortiGate-60F ip 10.140.0.2\n"
                        "VLAN 10 MGMT 10.140.10.0/24\n"
                        "VLAN 20 CAMERA 10.140.20.0/24\n"
                    ),
                )
                assert pppoe_secret not in json.dumps(imported)
                # Trigger deterministic Native AI Chat & incident-investigation skill via SDK
                chat_sub = sdk.send_chat_message(project_id, content="subnet 10.140.20.0/24")
                assert chat_sub["llm_called"] is False
                inc_run = sdk.start_skill_run(
                    project_id,
                    "incident-investigation",
                    inputs={"incident_description": "Baseline check before staged rollout"},
                )
                assert inc_run["skill_id"] == "incident-investigation"

        for req in c1.requirement_service.list_requirements(project_id):
            c1.requirement_service.confirm_or_update_requirement(
                project_id=project_id,
                requirement_id=req.id,
                update=ConfirmRequirementRequest(confirmation_status=ConfirmationStatus.CONFIRMED),
            )

        # Stage B: Multi-hop Discovery across Cisco -> MikroTik -> Fortinet + Investigation
        disc = c1.discovery_engine.run_discovery(
            DiscoveryRequest(
                project_id=project_id,
                seeds=[
                    DiscoverySeed(
                        hostname="CORE-SW14",
                        transport_type=TransportType.SSH,
                        host="10.140.0.10",
                        vendor_hint="cisco",
                    )
                ],
                max_depth=3,
                network_scope_cidrs=["10.140.0.0/16"],
                connection_budget=10,
                credential_profiles=[
                    CredentialProfileRef(
                        profile_id="e2e-prof",
                        username="netops",
                        credential_vault_key="e2e-ssh",
                    )
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert len(disc.devices) == 3
        devs = {d.hostname: d for d in c1.inventory_service.list_devices(project_id)}
        assert set(devs.keys()) == {"CORE-SW14", "GW-MT14", "FW-FG14"}

        c1.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=project_id,
                symptom="Check uplink health",
                seed_device_ids=[devs["CORE-SW14"].id],
                max_steps=2,
            ),
            probe_runner=lambda pid, _req: InvestigationProbeResult(
                probe_id=pid,
                healthy=True,
                root_cause_confirmed=True,
                confirmed_cause_title="Baseline uplinks healthy",
                evidence="CDP/LLDP neighbors verified",
            ),
        )

        # Stage C & D: Planning & Reconciliation
        bp = c1.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=project_id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.140.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW14",
                        vendor="cisco",
                        role=DeviceRole.CORE,
                        management_ip="10.140.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="GW-MT14",
                        vendor="mikrotik",
                        role=DeviceRole.ROUTER,
                        management_ip="10.140.0.1",
                    ),
                    DeviceRolePlan(
                        hostname="FW-FG14",
                        vendor="fortinet",
                        role=DeviceRole.FIREWALL,
                        management_ip="10.140.0.2",
                    ),
                ],
                routes=[
                    RoutingPlanEntry(prefix="0.0.0.0/0", next_hop="10.140.0.1", protocol="static")
                ],
                nat_rules=[
                    NatRuleSpec(
                        name="WAN_NAT",
                        source_cidr="10.140.0.0/16",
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
                    camera_cidr="10.140.20.0/24",
                    nvr_vlan_id=21,
                    nvr_cidr="10.140.21.0/24",
                    nvr_static_ip="10.140.21.10",
                ),
                wan_pppoe=WanPppoePlan(
                    wan_interface="ether1", isp_vlan_id=35, credential_vault_key="e2e-wan"
                ),
            )
        )
        recon = c1.reconciliation_engine.reconcile(bp)
        for drift in recon.drifts:
            c1.reconciliation_engine.resolve_drift(
                project_id=project_id,
                drift_id=drift.id,
                resolution_status=DriftResolutionStatus.ACCEPTED_UPDATE,
            )

        # Stage E: Configuration Render + SkillRunner network-deployment + Mid-run Restart!
        dep_run = c1.skill_runner.start_skill_run(
            project_id=project_id,
            skill_id="network-deployment",
            inputs={"requirements_bundle": "e2e_spec.txt"},
        )
        dep_run = c1.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Human Approval",
            stage_outputs={"vlans": len(bp.vlans)},
            workflow_status=WorkflowStatus.WAITING_APPROVAL,
        )
        c1.config_engine.render_and_version(
            project_id=project_id,
            device_id=devs["CORE-SW14"].id,
            blueprint=bp,
            current_config="hostname CORE-SW14\n",
        )
        c1.config_engine.render_and_version(
            project_id=project_id, device_id=devs["GW-MT14"].id, blueprint=bp
        )
        c1.config_engine.render_and_version(
            project_id=project_id, device_id=devs["FW-FG14"].id, blueprint=bp
        )
    finally:
        c1.shutdown()

    # Restart AppContainer mid-workflow and continue Stage F -> J!
    c2 = AppContainer(settings, credential_backend=shared_vault)
    c2.startup()
    try:
        c2.redactor.register_secret(ssh_secret)
        c2.redactor.register_secret(pppoe_secret)
        assert any(w.id == dep_run.workflow_id for w in c2.recovered_workflows)
        cfgs = {c.device_id: c for c in c2.config_engine.list_configurations(project_id)}

        # Stage F: L3 Human Approval on all 3 Wave 1 devices
        approvals_by_dev: dict[str, str] = {}
        for d in devs.values():
            cfg = cfgs[d.id]
            ticket = c2.approval_service.request_approval(
                project_id,
                CreateApprovalRequest(
                    workflow_id=dep_run.workflow_id,
                    device_id=d.id,
                    config_version_id=cfg.version_id,
                    approval_level=ApprovalLevel.L3,
                    diff_hash=cfg.diff_hash,
                ),
            )
            decided = c2.approval_service.decide(
                project_id=project_id,
                approval_id=ticket.id,
                action=ApprovalDecisionAction.APPROVE,
                actor="e2e-lead",
                expected_diff_hash=cfg.diff_hash,
            )
            assert decided.status == ApprovalStatus.APPROVED
            approvals_by_dev[d.id] = ticket.id

        c2.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Staged Deployment",
            workflow_status=WorkflowStatus.RUNNING,
        )

        # Stage G: Staged Dependency Deployment
        dep_res = c2.deployment_engine.execute_deployment(
            DeploymentExecutionRequest(
                project_id=project_id,
                workflow_id=dep_run.workflow_id,
                primary_approval_id=approvals_by_dev[devs["CORE-SW14"].id],
                environment_mode=EnvironmentMode.PRODUCTION,
                items=[
                    DeploymentDevicePlanItem(
                        device_id=devs["CORE-SW14"].id,
                        config_version_id=cfgs[devs["CORE-SW14"].id].version_id,
                        approval_id=approvals_by_dev[devs["CORE-SW14"].id],
                        action_category=ActionCategory.ROUTING_CHANGE,
                        idempotency_key="e2e-core",
                        connection_config=ConnectionConfig(
                            host="10.140.0.10",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        device_id=devs["GW-MT14"].id,
                        config_version_id=cfgs[devs["GW-MT14"].id].version_id,
                        approval_id=approvals_by_dev[devs["GW-MT14"].id],
                        action_category=ActionCategory.WAN_CHANGE,
                        idempotency_key="e2e-mt",
                        connection_config=ConnectionConfig(
                            host="10.140.0.1",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                    DeploymentDevicePlanItem(
                        device_id=devs["FW-FG14"].id,
                        config_version_id=cfgs[devs["FW-FG14"].id].version_id,
                        approval_id=approvals_by_dev[devs["FW-FG14"].id],
                        action_category=ActionCategory.FIREWALL_CHANGE,
                        idempotency_key="e2e-fg",
                        connection_config=ConnectionConfig(
                            host="10.140.0.2",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                ],
            ),
            transport_factory=_make_ssh,
        )
        assert dep_res.status == "COMPLETED"

        # Stage H: Validation across all 6 built-in groups with Wave 1 targets
        val = c2.validation_engine.run_validation(
            ValidationRunRequest(
                project_id=project_id,
                deployment_id=dep_res.id,
                workflow_id=dep_run.workflow_id,
                offline_only=False,
                targets=[
                    ValidationTargetSpec(
                        device_id=devs["CORE-SW14"].id,
                        connection_config=ConnectionConfig(
                            host="10.140.0.10",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                    ValidationTargetSpec(
                        device_id=devs["GW-MT14"].id,
                        connection_config=ConnectionConfig(
                            host="10.140.0.1",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                    ValidationTargetSpec(
                        device_id=devs["FW-FG14"].id,
                        connection_config=ConnectionConfig(
                            host="10.140.0.2",
                            transport_type=TransportType.SSH,
                            username="netops",
                            credential_id="e2e-ssh",
                        ),
                    ),
                ],
                checks=[
                    ValidationCheckSpec(
                        test_group=ValidationGroup.VLAN,
                        test_name="vlan_20_active",
                        device_id=devs["CORE-SW14"].id,
                        expected_result="VLAN 20 active on switch",
                        expected_vlan_id=20,
                    ),
                ],
            ),
            transport_factory=_make_ssh,
        )
        covered_groups = {r.test_group for r in val.results}
        assert covered_groups == set(ValidationGroup)
        assert not any(
            r.status in {ValidationStatus.FAIL, ValidationStatus.BLOCKED} for r in val.results
        )
        assert any(
            r.test_name == "vlan_20_active" and r.status == ValidationStatus.PASS
            for r in val.results
        )

        # Stage I: Export redacted documentation across all 7 formats
        for fmt in (
            DocumentationFormat.DOCX,
            DocumentationFormat.PDF,
            DocumentationFormat.XLSX,
            DocumentationFormat.CSV,
            DocumentationFormat.SVG,
            DocumentationFormat.PNG,
            DocumentationFormat.JSON,
        ):
            exp = c2.documentation_service.export_document(project_id=project_id, export_format=fmt)
            assert exp.redaction_verified is True

        # Finish network-deployment SkillRun
        finished = c2.skill_runner.advance_stage(
            skill_run_id=dep_run.id,
            stage_name="Handover",
            stage_outputs={"validation_run_id": val.id},
            workflow_status=WorkflowStatus.COMPLETED,
        )
        assert finished.status == WorkflowStatus.COMPLETED.value

        # Stage J: Learning candidate -> 2 passing evidences -> human VERIFIED -> stale check
        cand = c2.knowledge_service.create_candidate(
            skill_id="network-deployment",
            vendor="cisco",
            model="C9300-48P",
            firmware="17.9.4a",
            context="Campus 3-vendor Wave 1 deployment",
            content="Verify CDP + VLAN 20 trunk before camera NVR cutover",
            strip_project_identifiers=True,
        )
        c2.knowledge_service.add_evidence(
            item_id=cand.id,
            source_type="e2e_stage_h",
            evidence_summary=f"Validation run {val.id} passed all 6 groups",
            passed_regression=True,
        )
        c2.knowledge_service.promote(
            item_id=cand.id, target_status=KnowledgeStatus.OBSERVED, reviewer="e2e-lead"
        )
        c2.knowledge_service.add_evidence(
            item_id=cand.id,
            source_type="regression",
            evidence_summary="Second regression run verified clean",
            passed_regression=True,
        )
        ver = c2.knowledge_service.promote(
            item_id=cand.id, target_status=KnowledgeStatus.VERIFIED, reviewer="e2e-lead"
        )
        assert ver.status == KnowledgeStatus.VERIFIED
    finally:
        c2.shutdown()

    # Finally verify standalone MCP subprocess reads the exact Stage A-J persisted project + KB!
    env = os.environ.copy()
    env["NEA_ENV"] = "test"
    env["NEA_RUNTIME_DIR"] = str(runtime_dir)
    env["NEA_DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["PYTHONUNBUFFERED"] = "1"
    repo_root = Path(__file__).resolve().parents[2]
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "apps.mcp_server.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(repo_root),
        env=env,
    )
    try:
        def rpc(req_id: int | None, method: str, params: dict[str, Any] | None = None) -> Any:
            assert proc.stdin is not None and proc.stdout is not None
            frame: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
            if req_id is not None:
                frame["id"] = req_id
            if params is not None:
                frame["params"] = params
            proc.stdin.write((json.dumps(frame) + "\n").encode("utf-8"))
            proc.stdin.flush()
            if req_id is None:
                return None
            line = proc.stdout.readline().decode("utf-8")
            if not line:
                err_out = (
                    proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                )
                raise AssertionError(f"MCP subprocess exited early; stderr={err_out}")
            return json.loads(line)

        rpc(1, "initialize", {"protocolVersion": "2024-11-05"})
        rpc(None, "notifications/initialized", {})
        mcp_proj = rpc(
            2, "tools/call", {"name": "nea_get_project", "arguments": {"project_id": project_id}}
        )
        assert mcp_proj["result"]["structuredContent"]["device_count"] == 3
        mcp_kb = rpc(
            3,
            "tools/call",
            {
                "name": "nea_search_knowledge",
                "arguments": {"skill_id": "network-deployment", "status": "VERIFIED"},
            },
        )
        assert len(mcp_kb["result"]["structuredContent"]["items"]) == 1
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5)
        assert proc.returncode == 0

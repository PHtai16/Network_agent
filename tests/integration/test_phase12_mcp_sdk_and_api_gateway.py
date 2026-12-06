"""Phase 12 integration tests: standalone MCP Server, Client Adapter, REST/WS & SDK."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.websockets import WebSocketDisconnect

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.event_bus.bus import EventSeverity, LiveEvent
from integrations.mcp_client import MCPClientAdapter, MCPClientConfig
from sdk.python import NEAClient, NEAClientError
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    DeviceTransport,
    TransportType,
)


class _FakeCiscoTransport(DeviceTransport):
    transport_type = TransportType.SSH

    def __init__(self, config: ConnectionConfig) -> None:
        self.config = config
        self.state = ConnectionState.DISCONNECTED

    @property
    def target_key(self) -> str:
        return f"ssh://{self.config.host}:{self.config.port or 22}"

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        _ = (secret, enable_secret)
        self.state = ConnectionState.CONNECTED

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        _ = timeout_seconds
        cmd = command.lower()
        if "show version" in cmd:
            out = (
                "Cisco IOS XE Software, Version 17.9.4a\n"
                "SW-FALLBACK uptime is 2 weeks, 3 days\n"
                "cisco C9300-48P (X86) processor with 8192K bytes of memory.\n"
                "System Serial Number : FOC2026FB01\n"
            )
        else:
            out = ""
        return CommandResult(
            command=command,
            output=out,
            success=True,
            exit_code=0,
            transport_type=TransportType.SSH,
        )

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        _ = timeout_seconds
        return [
            CommandResult(
                command=c,
                output="",
                success=True,
                exit_code=0,
                transport_type=TransportType.SSH,
            )
            for c in commands
        ]

    def disconnect(self) -> None:
        self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        return self.state == ConnectionState.CONNECTED


class _OkExternalMCP:
    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        assert tool_name == "collect_facts"
        return {
            "hostname": "EXT-MCP-SW",
            "vendor": arguments["vendor"],
            "model": "C9300-48P",
            "os_version": "17.9.4a",
            "password": "ExternalSecretShouldBeRedacted",
        }


class _FailingExternalMCP:
    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        _ = (tool_name, arguments)
        raise TimeoutError("External MCP timed out")


@pytest.mark.integration
@pytest.mark.security
def test_phase12_standalone_mcp_subprocess_9_groups_and_security_denylist(
    tmp_path: Path,
) -> None:
    """Spawn python -m apps.mcp_server.server cleanly over stdio with zero stdout log noise."""
    runtime_dir = tmp_path / "mcp_runtime"
    db_file = runtime_dir / "mcp_test.db"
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
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(
        req_id: int | None,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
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
            err_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise AssertionError(f"MCP subprocess exited early; stderr={err_out}")
        return dict(json.loads(line))

    try:
        init_resp = rpc(1, "initialize", {"protocolVersion": "2024-11-05"})
        assert init_resp is not None
        assert init_resp["result"]["serverInfo"]["name"] == "nea-mcp-server"
        rpc(None, "notifications/initialized", {})

        list_resp = rpc(2, "tools/list", {})
        assert list_resp is not None
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        expected_representative = {
            "nea_list_projects",
            "nea_list_devices",
            "nea_import_requirement_text",
            "nea_generate_blueprint",
            "nea_get_topology",
            "nea_run_reconciliation",
            "nea_render_configuration",
            "nea_list_skills",
            "nea_run_skill",
            "nea_list_approvals",
            "nea_execute_deployment",
            "nea_run_validation",
            "nea_export_documentation",
            "nea_search_knowledge",
            "nea_submit_learning_candidate",
        }
        assert expected_representative.issubset(tool_names)
        assert not (tool_names & {"shell", "exec", "powershell", "self_approve", "dump_vault"})

        # Create project & import secret-bearing requirement -> must redact secret
        created = rpc(
            3,
            "tools/call",
            {
                "name": "nea_create_project",
                "arguments": {"name": "MCP Campus", "environment": "lab"},
            },
        )
        assert created is not None
        project_id = created["result"]["structuredContent"]["id"]

        imp = rpc(
            4,
            "tools/call",
            {
                "name": "nea_import_requirement_text",
                "arguments": {
                    "project_id": project_id,
                    "filename": "mcp_notes.txt",
                    "content_text": "enable secret McpSuperSecret!12\nVLAN 10 CORP 10.12.10.0/24\n",
                },
            },
        )
        assert imp is not None
        assert "McpSuperSecret!12" not in json.dumps(imp)
        assert REDACTED_TOKEN in json.dumps(imp)

        # Trigger both Core Skills independently from GUI (INT-GATE-01, INT-GATE-04)
        for idx, (skill_id, inputs) in enumerate(
            [
                ("incident-investigation", {"incident_description": "MCP triggered check"}),
                ("network-deployment", {"requirements_bundle": "mcp_notes.txt"}),
            ],
            start=5,
        ):
            s_resp = rpc(
                idx,
                "tools/call",
                {
                    "name": "nea_run_skill",
                    "arguments": {"project_id": project_id, "skill_id": skill_id, "inputs": inputs},
                },
            )
            assert s_resp is not None
            assert s_resp["result"]["structuredContent"]["skill_id"] == skill_id
            wf_id_for_bypass = s_resp["result"]["structuredContent"]["workflow_id"]

        # Knowledge candidate via MCP
        cand = rpc(
            7,
            "tools/call",
            {
                "name": "nea_submit_learning_candidate",
                "arguments": {
                    "skill_id": "incident-investigation",
                    "vendor": "cisco",
                    "context": "STP TCN storm",
                    "content": "Check edge portfast before core shutdown",
                },
            },
        )
        assert cand is not None
        assert cand["result"]["structuredContent"]["status"] == "EXPERIMENTAL"

        # Blocked tools & approval bypass attempts -> JSON-RPC -32003 (INT-GATE-05)
        for req_num, bad_tool in enumerate(
            ["shell", "exec", "self_approve", "dump_vault"],
            start=8,
        ):
            denied = rpc(req_num, "tools/call", {"name": bad_tool, "arguments": {}})
            assert denied is not None
            assert denied["error"]["code"] == -32003

        bypass = rpc(
            12,
            "tools/call",
            {
                "name": "nea_execute_deployment",
                "arguments": {
                    "project_id": project_id,
                    "workflow_id": wf_id_for_bypass,
                    "primary_approval_id": "missing-approval",
                    "items": [
                        {
                            "device_id": "dev-1",
                            "config_version_id": "cv-1",
                            "approval_id": None,
                            "idempotency_key": "mcp-bypass-test-1",
                            "connection_config": {
                                "host": "10.12.0.5",
                                "transport_type": "ssh",
                                "username": "nea",
                            },
                        }
                    ],
                },
            },
        )
        assert bypass is not None
        assert bypass["error"]["code"] == -32003
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=5)
        assert proc.returncode == 0


@pytest.mark.integration
def test_phase12_layer4_mcp_client_adapter_fallback_and_rest_ws_sdk(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify Layer 4 fallback to Wave 1 driver, REST/WS Bearer auth, rate limit & Python SDK."""
    settings = NEASettings(
        env="test",
        runtime_dir=tmp_runtime_settings.runtime_dir,
        database_url=tmp_runtime_settings.database_url,
        internal_api_token=SecretStr("nea-test-api-token-p12"),
        api_rate_limit_per_minute=25,
    )
    container = AppContainer(settings, credential_backend=InMemoryCredentialBackend())
    container.startup()
    try:
        # 1. Layer 4 MCP Client Adapter: external success vs internal Wave 1 fallback
        conn_cfg = ConnectionConfig(
            host="10.12.0.5",
            transport_type=TransportType.SSH,
            username="nea",
        )
        adapter_ok = MCPClientAdapter(
            config=MCPClientConfig(enabled=True),
            driver_registry=container.driver_registry,
            session_manager=container.session_manager,
            external_client=_OkExternalMCP(),
            redactor=container.redactor,
        )
        res_ext = adapter_ok.collect_device_facts(
            vendor="cisco",
            device_id="dev-ext",
            connection_config=conn_cfg,
            transport=_FakeCiscoTransport(conn_cfg),
        )
        assert res_ext.source == "external_mcp"
        assert res_ext.fallback_used is False
        assert res_ext.data["password"] == REDACTED_TOKEN

        adapter_fallback = MCPClientAdapter(
            config=MCPClientConfig(enabled=True),
            driver_registry=container.driver_registry,
            session_manager=container.session_manager,
            external_client=_FailingExternalMCP(),
            redactor=container.redactor,
        )
        res_fb = adapter_fallback.collect_device_facts(
            vendor="cisco",
            device_id="dev-fb",
            connection_config=conn_cfg,
            transport=_FakeCiscoTransport(conn_cfg),
        )
        assert res_fb.source == "internal_driver_fallback"
        assert res_fb.fallback_used is True
        assert res_fb.data["vendor"] == "cisco"
        assert res_fb.data["serial_number"] == "FOC2026FB01"

        # 2. REST Auth, Correlation ID, WebSocket auth/filter, Python SDK & rate limiting
        app = create_app(settings, container=container)
        with TestClient(app) as http_client:
            # Health works without token and includes X-Correlation-Id
            health_resp = http_client.get(
                "/api/v1/health",
                headers={"X-Correlation-Id": "cid-p12-check"},
            )
            assert health_resp.status_code == 200
            assert health_resp.headers["x-correlation-id"] == "cid-p12-check"

            # Unauthenticated / wrong Bearer rejected with 401
            assert http_client.get("/api/v1/projects").status_code == 401
            assert (
                http_client.get(
                    "/api/v1/projects",
                    headers={"Authorization": "Bearer wrong-token"},
                ).status_code
                == 401
            )

            # WebSocket rejects bad token with 1008
            with pytest.raises(WebSocketDisconnect) as ws_exc:
                with http_client.websocket_connect("/api/v1/ws/events?token=wrong"):
                    pass
            assert ws_exc.value.code == 1008

            # Valid SDK client talks to single Application Services layer (INT-GATE-02)
            with NEAClient(
                base_url="http://testserver",
                api_token="nea-test-api-token-p12",
                client=http_client,
            ) as sdk:
                p1 = sdk.create_project(name="SDK Campus 1", environment="lab")
                sdk.create_project(name="SDK Campus 2", environment="lab")
                paged = sdk.list_projects(limit=1, offset=0)
                assert len(paged) == 1
                assert len(sdk.list_projects()) >= 2

                sdk.register_device(
                    p1["id"],
                    hostname="CORE-SDK",
                    vendor="cisco",
                    model="C9300-48P",
                    management_ip="10.12.1.1",
                    discovery_state="Authenticated",
                )
                assert len(sdk.list_devices(p1["id"])) == 1
                chat = sdk.send_chat_message(p1["id"], content="subnet 10.12.50.0/24")
                assert chat["llm_called"] is False

                # Emit two events and test WebSocket severity + workflow filter
                container.event_bus.publish(
                    LiveEvent(
                        project_id=p1["id"],
                        workflow_id="wf-target",
                        event_type="test.warn",
                        severity=EventSeverity.WARNING,
                        payload={"note": "visible"},
                    )
                )
                container.event_bus.publish(
                    LiveEvent(
                        project_id=p1["id"],
                        workflow_id="wf-other",
                        event_type="test.info",
                        severity=EventSeverity.INFO,
                        payload={"note": "filtered-out"},
                    )
                )
                with http_client.websocket_connect(
                    f"/api/v1/ws/events?project_id={p1['id']}"
                    "&workflow_id=wf-target&severity=WARNING"
                    "&token=nea-test-api-token-p12"
                ) as ws:
                    evt = ws.receive_json()
                    assert evt["workflow_id"] == "wf-target"
                    assert evt["severity"] == "WARNING"

                # Trigger sliding-window rate limiter (limit=25/min) -> 429
                saw_429 = False
                for _ in range(30):
                    try:
                        sdk.list_skills()
                    except NEAClientError as err:
                        if err.status_code == 429:
                            saw_429 = True
                            break
                assert saw_429 is True
    finally:
        container.shutdown()

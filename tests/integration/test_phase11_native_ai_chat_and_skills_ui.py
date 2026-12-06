"""Phase 11 integration tests: Native AI Chat, Model Adapter, Guardrails & Skills UI."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from ai.model_adapter import (
    ModelAdapterRegistry,
    ModelProviderConfig,
    ModelProviderError,
    ModelProviderType,
    ModelRequest,
    ProviderCallErrorKind,
)
from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import AuthorizationError
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


@pytest.mark.unit
@pytest.mark.security
def test_model_adapter_multi_provider_honest_usage_and_error_classification() -> None:
    """Verify multi-provider switching, secret masking, None telemetry, and retry handling."""
    backend = InMemoryCredentialBackend()
    container = AppContainer(NEASettings(), credential_backend=backend)
    api_secret = "sk-live-phase11-secret-999"
    container.vault_service.store_credential(
        CredentialStoreRequest(
            vault_key="openai-p11",
            scope="ai_provider",
            secret_value=SecretStr(api_secret),
            username_hint="openai",
        )
    )

    seen_auth_headers: list[str] = []
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        seen_auth_headers.append(request.headers.get("authorization", ""))
        if attempts == 1:
            return httpx.Response(503, json={"error": "temporary"})
        # Provider omits usage/cost intentionally -> MUST remain None (never fabricated)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"content": f"Echo secret check {api_secret} done"},
                        "finish_reason": "stop",
                    }
                ]
            },
        )

    registry = ModelAdapterRegistry(
        vault_service=container.vault_service,
        redactor=container.redactor,
        transport=httpx.MockTransport(handler),
    )
    registry.register_provider(
        ModelProviderConfig(
            id="p-openai",
            name="OpenAI Compatible",
            provider_type=ModelProviderType.OPENAI_COMPATIBLE,
            base_url="https://api.example.invalid",
            model_name="gpt-test",
            api_key_vault_key="openai-p11",
            max_retries=1,
            retry_backoff_seconds=0.0,
        ),
        set_default=True,
    )
    registry.register_provider(
        ModelProviderConfig(
            id="p-local",
            name="Ollama Local",
            provider_type=ModelProviderType.OLLAMA,
            base_url="http://127.0.0.1:11434",
            model_name="qwen2.5",
        )
    )

    assert len(registry.list_providers()) == 2
    resp = registry.generate(ModelRequest(messages=[{"role": "user", "content": "hello"}]))
    assert resp.attempts == 2
    assert api_secret not in resp.content
    assert REDACTED_TOKEN in resp.content
    assert resp.usage.prompt_tokens is None
    assert resp.usage.estimated_cost_usd is None
    assert seen_auth_headers[0] == f"Bearer {api_secret}"

    registry.set_default_provider("p-local")
    default_cfg = registry.get_default_provider()
    assert default_cfg is not None
    assert default_cfg.id == "p-local"

    registry.set_transport(
        httpx.MockTransport(lambda _req: (_ for _ in ()).throw(httpx.TimeoutException("timed out")))
    )
    with pytest.raises(ModelProviderError) as exc_info:
        registry.generate(ModelRequest(provider_id="p-openai", messages=[]))
    assert exc_info.value.kind == ProviderCallErrorKind.TIMEOUT


@pytest.mark.integration
@pytest.mark.security
def test_phase11_native_chat_deterministic_routing_guardrails_skills_and_offline_resilience(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify deterministic router, Skills UI/API, guardrails, offline resilience, and restart."""
    backend = InMemoryCredentialBackend()
    container = AppContainer(tmp_runtime_settings, credential_backend=backend)
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase11 AI Site", environment="lab")
        )
        other_proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase11 Isolated Site", environment="lab")
        )
        container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="SW-P11-CORE",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.11.0.10",
                role="core",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )

        # Configure a provider that tracks whether LLM HTTP is actually called
        llm_calls = 0

        def ok_handler(request: httpx.Request) -> httpx.Response:
            nonlocal llm_calls
            llm_calls += 1
            body = json.loads(request.content.decode("utf-8"))
            assert "enable secret" not in json.dumps(body)
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    "Recommended design review on SW-P11-CORE completed; "
                                    "proceed via Policy Engine approval workflow."
                                )
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 25,
                        "total_tokens": 145,
                    },
                },
            )

        container.model_adapter_registry.set_transport(httpx.MockTransport(ok_handler))
        container.model_adapter_registry.register_provider(
            ModelProviderConfig(
                id="mock-llm",
                name="Mock LLM",
                provider_type=ModelProviderType.OPENAI_COMPATIBLE,
                base_url="https://llm.local.invalid",
                model_name="nea-planner-1",
                max_retries=1,
                retry_backoff_seconds=0.0,
            ),
            set_default=True,
        )

        # 1. Pure algorithmic & CRUD tasks MUST NOT invoke LLM
        subnet_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="calculate subnet 10.11.20.0/24",
        )
        assert subnet_turn.llm_called is False
        assert subnet_turn.route_kind == "subnet_calc"
        assert "255.255.255.0" in subnet_turn.assistant_message.content

        ip_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="validate ip 10.11.0.10",
        )
        assert ip_turn.llm_called is False
        assert ip_turn.route_kind == "ip_validation"
        assert "Valid IPv4" in ip_turn.assistant_message.content

        bad_ip_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="validate ip 999.10.0.1",
        )
        assert bad_ip_turn.llm_called is False
        assert "Invalid IP" in bad_ip_turn.assistant_message.content

        crud_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="list devices",
        )
        assert crud_turn.llm_called is False
        assert crud_turn.assistant_message.metadata["data"]["count"] == 1

        # 2. Both Core Skills invocable from Native Chat without LLM call (INT-GATE-03)
        inc_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="/skill incident-investigation Packet loss between VLAN 10 and 20",
        )
        assert inc_turn.llm_called is False
        assert inc_turn.route_kind == "skill_trigger"

        dep_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="/skill network-deployment building-a-spec",
        )
        assert dep_turn.llm_called is False
        assert dep_turn.route_kind == "skill_trigger"
        assert llm_calls == 0

        # 3. Open-ended reasoning invokes ModelAdapter and passes redacted Project Context
        ai_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="Summarize architectural readiness for this campus switch rollout.",
        )
        assert ai_turn.llm_called is True
        assert ai_turn.provider_status == "online"
        assert llm_calls == 1

        # 4. Security Guardrails (P11.06): forbid shell, transport write, self-approve, cross-proj
        for forbidden_tool in (
            "shell",
            "exec",
            "direct_transport_write",
            "self_approve",
            "bypass_approval",
            "read_vault_secret",
        ):
            with pytest.raises(AuthorizationError):
                container.ai_tool_registry.invoke(
                    tool_name=forbidden_tool,
                    bound_project_id=proj.id,
                    arguments={},
                )

        with pytest.raises(AuthorizationError):
            container.ai_tool_registry.invoke(
                tool_name="list_devices",
                bound_project_id=proj.id,
                arguments={"project_id": other_proj.id},
            )

        denied_audits = [
            e for e in container.audit_service.list_by_project(proj.id) if e.outcome == "denied"
        ]
        assert len(denied_audits) >= 7

        # 5. Offline / 429 / 500 / malformed schema resilience (P11.07)
        failure_cases: list[tuple[httpx.MockTransport, str]] = [
            (
                httpx.MockTransport(
                    lambda _req: (_ for _ in ()).throw(httpx.ConnectError("offline"))
                ),
                "offline",
            ),
            (
                httpx.MockTransport(lambda _req: httpx.Response(429, json={"error": "rate"})),
                "rate_limited",
            ),
            (
                httpx.MockTransport(lambda _req: httpx.Response(500, json={"error": "boom"})),
                "upstream_error",
            ),
            (
                httpx.MockTransport(lambda _req: httpx.Response(200, text="not-json")),
                "invalid_schema",
            ),
        ]
        for transport, expected_status in failure_cases:
            container.model_adapter_registry.set_transport(transport)
            degraded = container.native_chat_service.send_message(
                project_id=proj.id,
                content="Explain VLAN trunking tradeoffs while offline.",
            )
            assert degraded.provider_status == expected_status
            assert "remain fully operational" in degraded.assistant_message.content

        # 6. REST API checks: Skill detail UI endpoint, Chat endpoints & core CRUD unaffected
        app = create_app(tmp_runtime_settings, container=container)
        with TestClient(app) as client:
            assert client.get(f"/api/v1/projects/{proj.id}/devices").status_code == 200
            assert client.get(f"/api/v1/projects/{proj.id}/topology").status_code == 200
            assert client.get(f"/api/v1/projects/{proj.id}/workflows").status_code == 200

            skill_resp = client.get("/api/v1/skills/network-deployment")
            assert skill_resp.status_code == 200
            skill_detail = skill_resp.json()
            assert len(skill_detail["stages"]) == 12
            assert "cisco" in skill_detail["supported_device_matrix"]["wave_1"]

            runs_resp = client.get(f"/api/v1/projects/{proj.id}/skill-runs")
            assert runs_resp.status_code == 200
            assert len(runs_resp.json()) >= 2

            ctx_resp = client.get(f"/api/v1/projects/{proj.id}/context")
            assert ctx_resp.status_code == 200
            assert ctx_resp.json()["device_count"] == 1

            post_chat = client.post(
                f"/api/v1/projects/{proj.id}/chat/messages",
                json={"content": "sha256 nea-phase11"},
            )
            assert post_chat.status_code == 201
            assert post_chat.json()["route_kind"] == "sha256"
    finally:
        container.shutdown()

    # 7. Restart recovery: second AppContainer loads persisted chat history & skill runs
    container_restarted = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container_restarted.startup()
    try:
        persisted_msgs = container_restarted.native_chat_service.list_messages(proj.id)
        assert len(persisted_msgs) >= 16
        persisted_runs = container_restarted.skill_runner.list_runs(proj.id)
        assert {r.skill_id for r in persisted_runs} >= {
            "incident-investigation",
            "network-deployment",
        }
    finally:
        container_restarted.shutdown()

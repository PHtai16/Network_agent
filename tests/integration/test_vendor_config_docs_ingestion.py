"""Integration tests for 8-vendor official CLI docs, sequential loader, and Agent wiring."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from ai.knowledge import (
    CANONICAL_VENDOR_ORDER,
    KnowledgeStatus,
    VendorDocLoader,
)
from apps.api.cli import main as cli_main
from apps.api.main import create_app
from apps.mcp_server.server import NEAMCPServer
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from drivers.base.models import VerificationStatus
from drivers.base.registry import build_default_registries
from network.configuration.templates import render_vendor_configuration
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.investigation.engine import InvestigationProbeResult, InvestigationRequest
from network.planning.models import (
    DeviceRole,
    DeviceRolePlan,
    NetworkPlanRequest,
    NormalizedPolicyRule,
    VlanPlanSpec,
)
from sdk.python import NEAClient, NEAClientError
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor
from transports.session_manager.manager import ConnectionSessionManager

_FORBIDDEN_SAMPLE_SECRET_RE = re.compile(
    r"(?i)(StrongEnableP@ss|StrongUserP@ss|your_password|cisco123|admin123)"
)


def test_all_eight_vendor_packs_schema_safety_and_wave1_syntax(tmp_path: Path) -> None:
    redactor = SecretRedactor()
    loader = VendorDocLoader(Path("configs/vendor_docs"), redactor=redactor)
    count = loader.load_all()
    assert count == 10

    summaries = loader.list_vendors()
    assert tuple(s.vendor for s in summaries) == CANONICAL_VENDOR_ORDER

    wave1 = {s.vendor: s for s in summaries if s.wave == 1}
    wave2 = {s.vendor: s for s in summaries if s.wave == 2}
    assert set(wave1) == {"cisco", "mikrotik", "fortinet"}
    assert set(wave2) == {"juniper", "huawei", "aruba", "tp-link", "ruijie", "h3c", "peplink"}
    assert all(s.driver_status == "NOT_IMPLEMENTED" for s in wave2.values())

    container_like_dr, _ = build_default_registries()
    sessions = ConnectionSessionManager(transcripts_dir=tmp_path / "tr", redactor=redactor)

    for summary in summaries:
        pack = loader.get_pack(summary.vendor, redact=False)
        for topic in pack.topics:
            assert topic.citations
            assert not _FORBIDDEN_SAMPLE_SECRET_RE.search(topic.cli_template)
            for citation in topic.citations:
                assert "vertexaisearch.cloud.google.com" not in citation.url

        if pack.wave == 1:
            drv = container_like_dr.get_driver(pack.vendor, session_manager=sessions)
            for topic in pack.topics:
                syntax = drv.validate_vendor_syntax(topic.cli_template.splitlines())
                assert syntax.valid is True, (
                    f"{pack.vendor}:{topic.topic_id} invalid: {syntax.errors}"
                )


def test_wave1_template_fixes_for_mikrotik_and_fortinet(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Template Check", environment="lab")
        )
        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="DATA", cidr="192.168.10.0/24")],
                devices=[
                    DeviceRolePlan(hostname="MT-GW", vendor="mikrotik", role=DeviceRole.ROUTER),
                    DeviceRolePlan(hostname="FG-FW", vendor="fortinet", role=DeviceRole.FIREWALL),
                ],
                policies=[
                    NormalizedPolicyRule(
                        name="LAN_TO_WAN",
                        source="LAN_SUBNET",
                        destination="all",
                        service="HTTP",
                        action="allow",
                    )
                ],
            )
        )
        mt_lines = render_vendor_configuration(vendor="mikrotik", hostname="MT-GW", blueprint=bp)
        fg_lines = render_vendor_configuration(vendor="fortinet", hostname="FG-FW", blueprint=bp)

        assert any(
            line.startswith("/ip/dhcp-server/add name=dhcp-v10 ")
            and "address-pool=pool-v10" in line
            for line in mt_lines
        )
        fg_joined = "\n".join(fg_lines)
        for required_line in (
            'set vdom "root"',
            "set type vlan",
            'set srcintf "any"',
            'set dstintf "any"',
            'set srcaddr "LAN_SUBNET"',
            'set dstaddr "all"',
            'set schedule "always"',
            'set service "HTTP"',
        ):
            assert required_line in fg_joined

        m_drv = container.driver_registry.get_driver(
            "mikrotik", session_manager=container.session_manager
        )
        f_drv = container.driver_registry.get_driver(
            "fortinet", session_manager=container.session_manager
        )
        assert m_drv.validate_vendor_syntax(mt_lines).valid is True
        assert f_drv.validate_vendor_syntax(fg_lines).valid is True
    finally:
        container.shutdown()


def test_sequential_ingestion_idempotency_and_direct_agent_wiring(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        # 1. Sequential vendor-by-vendor seeding stays OBSERVED and strictly idempotent
        first_run = container.seed_vendor_docs(actor="seed-script")
        assert tuple(first_run.vendor_order) == CANONICAL_VENDOR_ORDER
        assert first_run.total_topics > 60
        assert first_run.total_created == first_run.total_topics
        assert first_run.total_updated == 0
        assert first_run.total_skipped == 0

        second_run = container.seed_vendor_docs(actor="seed-script")
        assert second_run.total_created == 0
        assert second_run.total_updated == 0
        assert second_run.total_skipped == first_run.total_topics

        # Knowledge promotion gate remains intact: zero auto-VERIFIED items
        assert container.knowledge_service.retrieve_verified(limit=50) == []
        observed_items = container.knowledge_service.list_items(
            status=KnowledgeStatus.OBSERVED,
            include_stale=False,
        )
        assert len(observed_items) == first_run.total_topics
        assert all(
            any(ev.source_type == "official_vendor_docs" for ev in item.evidences)
            for item in observed_items
        )

        # 2. Wave 2 capabilities remain NOT_IMPLEMENTED and blocked from live Config push
        for wave2_vendor in ("juniper", "huawei", "aruba", "tp-link", "ruijie", "h3c", "peplink"):
            profile = container.capability_registry.resolve(wave2_vendor)
            assert profile.verification_status == VerificationStatus.NOT_IMPLEMENTED

        # 3. Direct retrieval in ConfigurationEngine & AdaptiveInvestigationEngine
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Vendor Docs Wiring Lab", environment="lab")
        )
        cisco_dev = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="SW-CORE",
                vendor="cisco",
                model="C9300-48P",
                management_ip="10.90.0.10",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="DATA", cidr="10.90.10.0/24")],
                devices=[
                    DeviceRolePlan(hostname="SW-CORE", vendor="cisco", role=DeviceRole.CORE)
                ],
            )
        )
        rendered = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=cisco_dev.id,
            blueprint=bp,
            allow_unreconciled=True,
        )
        assert rendered.knowledge_hints == []
        assert any("[DOC:cisco:commit_rollback]" in ref for ref in rendered.vendor_doc_references)
        assert any("NOT_HARDWARE_VERIFIED" in ref for ref in rendered.vendor_doc_references)

        inv = container.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=proj.id,
                symptom="Cisco VLAN trunk drop and DHCP timeout",
                seed_device_ids=[cisco_dev.id],
                max_steps=1,
            ),
            probe_runner=lambda probe_id, req: InvestigationProbeResult(
                probe_id=probe_id,
                healthy=False,
                evidence="Mock trunk check",
            ),
        )
        assert inv.knowledge_hints == []
        assert any("[DOC:cisco:" in ref for ref in inv.vendor_doc_references)

        # 4. Deterministic Native AI Chat & AiToolRegistry (zero LLM tokens)
        catalog_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="list vendor docs",
        )
        assert catalog_turn.llm_called is False
        assert catalog_turn.route_kind == "vendor_doc_catalog"
        assert "juniper (Wave 2" in catalog_turn.assistant_message.content

        lookup_turn = container.native_chat_service.send_message(
            project_id=proj.id,
            content="cli ref fortinet dhcp",
        )
        assert lookup_turn.llm_called is False
        assert lookup_turn.route_kind == "vendor_doc_lookup"
        assert "config ip-range" in lookup_turn.assistant_message.content

        tool_res = container.ai_tool_registry.invoke(
            tool_name="lookup_vendor_docs",
            bound_project_id=proj.id,
            arguments={"vendor": "mikrotik", "query": "pppoe", "limit": 2},
        )
        assert tool_res.ok is True
        assert tool_res.data["count"] >= 1
        assert REDACTED_TOKEN in json.dumps(tool_res.data) or "pppoe" in json.dumps(tool_res.data)

        # 5. MCP Server direct read-only vendor doc tools
        mcp = NEAMCPServer(container)
        mcp_list = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "nea_list_vendor_docs", "arguments": {}},
            }
        )
        assert mcp_list is not None
        assert len(mcp_list["result"]["structuredContent"]["vendors"]) == 10

        mcp_ref = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "nea_get_vendor_config_reference",
                    "arguments": {"vendor": "huawei", "category": "commit_rollback", "limit": 2},
                },
            }
        )
        assert mcp_ref is not None
        assert mcp_ref["result"]["structuredContent"]["vendor_summary"]["driver_status"] == (
            "NOT_IMPLEMENTED"
        )

        # 6. FastAPI REST + Python SDK NEAClient
        app = create_app(tmp_runtime_settings, container=container)
        with TestClient(app) as client:
            sdk = NEAClient(base_url="http://testserver", client=client)
            sdk_list = sdk.list_vendor_docs()
            assert len(sdk_list) == 10

            junos_pack = sdk.get_vendor_doc("junos")
            assert junos_pack["vendor"] == "juniper"
            assert junos_pack["driver_status"] == "NOT_IMPLEMENTED"

            search_hits = sdk.search_vendor_docs(vendor="aruba", query="checkpoint", limit=3)
            assert any(hit["topic_id"] == "commit_rollback" for hit in search_hits)

            ingest_again = sdk.ingest_vendor_docs(vendors=["cisco", "mikrotik"])
            assert ingest_again["total_created"] == 0
            assert ingest_again["total_skipped"] == ingest_again["total_topics"]

            try:
                sdk.get_vendor_doc("unknown_vendor")
                raise AssertionError("Expected 404 NEAClientError for unknown vendor")
            except NEAClientError as exc:
                assert exc.status_code == 404
    finally:
        container.shutdown()

    # 7. CLI --seed-vendor-docs end-to-end check on isolated runtime dir
    cli_runtime = tmp_path / "cli_seed_rt"
    assert cli_main(["--runtime-dir", str(cli_runtime), "--seed-vendor-docs"]) == 0
    assert (
        cli_main(["--runtime-dir", str(cli_runtime), "--seed-vendor-docs", "--vendor", "cisco"])
        == 0
    )

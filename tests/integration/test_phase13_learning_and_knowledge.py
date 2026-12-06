"""Phase 13 integration tests: Learning & Knowledge Engine promotion, sanitization, stale check."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ai.knowledge import KnowledgeStatus
from apps.api.main import create_app
from apps.mcp_server.server import NEAMCPServer
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ValidationError
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.investigation.engine import InvestigationProbeResult, InvestigationRequest
from network.planning.models import DeviceRole, DeviceRolePlan, NetworkPlanRequest, VlanPlanSpec
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


@pytest.mark.integration
@pytest.mark.security
def test_phase13_knowledge_sanitization_4_state_promotion_and_stale_detection(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Verify sanitizer, 4-state promotion guards, stale detection & retrieval integration."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        # 1. Sensitive secrets & private project IPs blocked / stripped (P13.06)
        secret_tok = "KbProjectSecret!13"
        container.redactor.register_secret(secret_tok)
        cand = container.knowledge_service.create_candidate(
            skill_id="network-deployment",
            vendor="cisco",
            model="C9300-48P",
            firmware="17.9.4a",
            context="SVI DHCP relay on core switch 10.99.10.1",
            content=(
                f"Always commit VLAN database before binding gateway 192.168.50.1; "
                f"never pass enable secret {secret_tok}"
            ),
            confidence=0.85,
            actor="engineer-tai",
            strip_project_identifiers=True,
        )
        assert cand.status == KnowledgeStatus.EXPERIMENTAL
        assert secret_tok not in cand.content
        assert REDACTED_TOKEN in cand.content
        assert "10.99.10.1" not in cand.context
        assert "<SITE_PRIVATE_IP>" in cand.context
        assert "192.168.50.1" not in cand.content

        # Direct EXPERIMENTAL -> VERIFIED blocked
        with pytest.raises(ValidationError):
            container.knowledge_service.promote(
                item_id=cand.id,
                target_status=KnowledgeStatus.VERIFIED,
                reviewer="lead-reviewer",
            )

        # Failed deployment CANNOT promote to OBSERVED (P13.04)
        container.knowledge_service.add_evidence(
            item_id=cand.id,
            source_type="deployment",
            evidence_summary="Initial deploy failed on syntax check",
            passed_regression=False,
        )
        with pytest.raises(ValidationError):
            container.knowledge_service.promote(
                item_id=cand.id,
                target_status=KnowledgeStatus.OBSERVED,
                reviewer="lead-reviewer",
            )

        # Attach 1st passing evidence -> OBSERVED allowed
        container.knowledge_service.add_evidence(
            item_id=cand.id,
            source_type="mock_deploy",
            evidence_summary="First clean mock deployment & preflight pass",
            passed_regression=True,
        )
        observed = container.knowledge_service.promote(
            item_id=cand.id,
            target_status=KnowledgeStatus.OBSERVED,
            reviewer="lead-reviewer",
        )
        assert observed.status == KnowledgeStatus.OBSERVED

        # Single-run promotion to VERIFIED MUST be blocked (only 1 passing evidence!)
        with pytest.raises(ValidationError):
            container.knowledge_service.promote(
                item_id=cand.id,
                target_status=KnowledgeStatus.VERIFIED,
                reviewer="lead-reviewer",
            )

        # Attach 2nd passing evidence; still block non-human reviewer ("ai")
        container.knowledge_service.add_evidence(
            item_id=cand.id,
            source_type="regression",
            evidence_summary="Second regression verification pass",
            passed_regression=True,
        )
        with pytest.raises(ValidationError):
            container.knowledge_service.promote(
                item_id=cand.id,
                target_status=KnowledgeStatus.VERIFIED,
                reviewer="ai",
            )

        # Explicit human reviewer promotes OBSERVED -> VERIFIED
        verified = container.knowledge_service.promote(
            item_id=cand.id,
            target_status=KnowledgeStatus.VERIFIED,
            reviewer="lead-network-architect",
            reason="Two clean regression passes verified",
        )
        assert verified.status == KnowledgeStatus.VERIFIED
        assert verified.last_verified_at is not None
        assert verified.version == 3

        # Also create an EXPERIMENTAL incident-investigation item and verify it is NOT retrieved
        unverified_inc = container.knowledge_service.create_candidate(
            skill_id="incident-investigation",
            vendor="mikrotik",
            model="CCR2004",
            firmware="7.14",
            context="PPPoE drop",
            content="Experimental unverified hunch",
        )
        verified_inc = container.knowledge_service.create_candidate(
            skill_id="incident-investigation",
            vendor="cisco",
            model="C9300-48P",
            firmware="17.9.4a",
            context="Trunk native VLAN mismatch",
            content="Check show interfaces trunk before STP recalculation",
        )
        for idx in range(2):
            container.knowledge_service.add_evidence(
                item_id=verified_inc.id,
                source_type="investigation_regression",
                evidence_summary=f"Regression pass #{idx + 1}",
                passed_regression=True,
            )
        container.knowledge_service.promote(
            item_id=verified_inc.id,
            target_status=KnowledgeStatus.OBSERVED,
            reviewer="engineer-tai",
        )
        container.knowledge_service.promote(
            item_id=verified_inc.id,
            target_status=KnowledgeStatus.VERIFIED,
            reviewer="lead-network-architect",
        )

        # 2. Shared engines receive ONLY VERIFIED, non-stale hints (P13.03)
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase13 Knowledge Site", environment="lab")
        )
        core = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="SW-K13",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.13.0.10",
                role="core",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        inv_report = container.investigation_engine.run_investigation(
            InvestigationRequest(project_id=proj.id, symptom="VLAN trunk packet loss"),
            probe_runner=lambda probe_id, _req: InvestigationProbeResult(
                probe_id=probe_id,
                healthy=False,
                root_cause_confirmed=True,
                confirmed_cause_title="Trunk mismatch confirmed",
                evidence="show interfaces trunk",
            ),
        )
        assert any("show interfaces trunk" in h for h in inv_report.knowledge_hints)
        assert all("Experimental unverified" not in h for h in inv_report.knowledge_hints)
        assert unverified_inc.id != verified_inc.id

        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[
                    VlanPlanSpec(
                        vlan_id=10,
                        name="MGMT",
                        purpose="Mgmt",
                        cidr="10.13.10.0/24",
                    )
                ],
                devices=[
                    DeviceRolePlan(
                        hostname="SW-K13",
                        vendor="cisco",
                        role=DeviceRole.CORE,
                        management_ip="10.13.0.10",
                    )
                ],
            )
        )
        rendered = container.config_engine.render_and_version(
            project_id=proj.id,
            device_id=core.id,
            blueprint=bp,
            allow_unreconciled=True,
        )
        assert any(
            "Commit VLAN database" in h or "commit VLAN" in h
            for h in rendered.knowledge_hints
        )

        # 3. Stale detection preserves history & excludes stale from retrieval (P13.05)
        stale_res = container.knowledge_service.detect_stale(
            skill_id="network-deployment",
            vendor="cisco",
            model="C9300-48P",
            current_firmware="17.12.1",
        )
        assert cand.id in stale_res.marked_stale_ids
        assert stale_res.preserved_history is True
        preserved = container.knowledge_service.get_item(cand.id)
        assert preserved.is_stale is True
        assert preserved.status == KnowledgeStatus.VERIFIED
        assert len(preserved.evidences) == 3

        assert (
            container.knowledge_service.retrieve_verified(
                skill_id="network-deployment",
                vendor="cisco",
                model="C9300-48P",
            )
            == []
        )

        # Deprecation lifecycle allowed cleanly
        dep = container.knowledge_service.promote(
            item_id=cand.id,
            target_status=KnowledgeStatus.DEPRECATED,
            reviewer="lead-network-architect",
            reason="Replaced for 17.12.x",
        )
        assert dep.status == KnowledgeStatus.DEPRECATED

        # 4. REST API & MCP Server integration (P13.07)
        mcp = NEAMCPServer(container)
        mcp_search = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "nea_search_knowledge",
                    "arguments": {"skill_id": "incident-investigation", "status": "VERIFIED"},
                },
            }
        )
        assert mcp_search is not None
        assert len(mcp_search["result"]["structuredContent"]["items"]) == 1

        app = create_app(tmp_runtime_settings, container=container)
        with TestClient(app) as client:
            assert client.get("/api/v1/knowledge?include_stale=true").status_code == 200
            ret = client.get(
                "/api/v1/knowledge/retrieve",
                params={"skill_id": "incident-investigation", "vendor": "cisco"},
            )
            assert ret.status_code == 200
            assert len(ret.json()) == 1
    finally:
        container.shutdown()

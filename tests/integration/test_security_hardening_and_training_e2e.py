"""Security hardening abuse tests and 10-vendor offline training loop E2E tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai.knowledge import (
    CANONICAL_VENDOR_ORDER,
    FieldDocStore,
    KnowledgeStatus,
)
from ai.model_adapter import ModelAdapterRegistry, ModelProviderConfig, ModelProviderType
from ai.training import (
    NetworkScenario,
    ScenarioCategory,
    build_training_loop,
)
from apps.api.cli import main as cli_main
from apps.api.main import create_app
from apps.mcp_server.server import NEAMCPServer
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.exceptions import AuthorizationError, ValidationError
from network.field import FieldOperationsService
from network.inventory.field_inventory import FieldDeviceInventory, FieldDeviceRecord
from security.credentials.vault import CredentialVaultService, InMemoryCredentialBackend
from security.redaction.redactor import SecretRedactor
from transports.guards import ReadOnlyCommandGuard
from transports.session_manager.manager import ConnectionSessionManager


def test_security_hardening_path_ssrf_headers_and_guards(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    redactor = SecretRedactor()

    # 1. FieldDocStore rejects traversal tokens in vendor identifier
    docs_store = FieldDocStore(
        Path("references"),
        redactor=redactor,
        notes_dir=tmp_path / "notes",
    )
    with pytest.raises(ValidationError):
        docs_store.save_field_note(
            title="Traversal Probe",
            vendor="../../escape",
            symptom="link down",
            root_cause="cable fault",
        )
    valid_note = docs_store.save_field_note(
        title="H3C Trunk Note",
        vendor="h3c",
        symptom="VLAN 20 dropped",
        root_cause="Missing port trunk permit vlan 20",
    )
    assert Path(valid_note.note_path).resolve().is_relative_to((tmp_path / "notes").resolve())

    # 2. FieldOperationsService enforces allowed_file_roots, 2 MB limit, and manifest_dir bounds
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.cfg"
    outside_file.write_text("hostname OUTSIDE\n", encoding="utf-8")

    inv = FieldDeviceInventory(tmp_path / "devices.yaml")
    inv.upsert_device(FieldDeviceRecord(name="sw1", host="10.88.0.1", vendor="cisco"))
    fops = FieldOperationsService(
        runtime_dir=tmp_path / "rt",
        inventory=inv,
        vault_service=CredentialVaultService(
            backend=InMemoryCredentialBackend(), redactor=redactor
        ),
        redactor=redactor,
        driver_registry=AppContainer(
            tmp_runtime_settings, credential_backend=InMemoryCredentialBackend()
        ).driver_registry,
        capability_registry=AppContainer(
            tmp_runtime_settings, credential_backend=InMemoryCredentialBackend()
        ).capability_registry,
        session_manager=ConnectionSessionManager(
            transcripts_dir=tmp_path / "tr", redactor=redactor
        ),
        allowed_file_roots=[allowed_dir],
    )
    with pytest.raises(AuthorizationError):
        fops.diff_configs(left_path=str(outside_file), right_text="hostname B\n")
    with pytest.raises(AuthorizationError):
        fops.stage_config("sw1", config_file=outside_file)

    oversize_file = allowed_dir / "too_big.cfg"
    oversize_file.write_bytes(b"!\n" + b"a" * 2_000_050)
    with pytest.raises(ValidationError):
        fops.stage_config("sw1", config_file=oversize_file)

    manifest_file = allowed_dir / "manifest.yaml"
    manifest_file.write_text(
        "name: escape-test\nsteps:\n  - step_id: s1\n    device_name: sw1\n"
        "    config_file: ../outside/secret.cfg\n",
        encoding="utf-8",
    )
    with pytest.raises(AuthorizationError):
        fops.stage_batch_plan(manifest_file)

    # 3. MCP server denies file paths outside runtime_dir / project_root / cwd with -32003
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        mcp = NEAMCPServer(container)
        denied_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "nea_diff_configs",
                    "arguments": {
                        "left_path": str(Path(r"C:\Windows\System32\drivers\etc\hosts")),
                        "right_text": "clean",
                    },
                },
            }
        )
        assert denied_resp is not None
        assert denied_resp["error"]["code"] == -32003

        # 4. FastAPI responses emit security hardening headers
        app = create_app(tmp_runtime_settings, container=container)
        with TestClient(app) as client:
            health_resp = client.get("/api/v1/health")
            assert health_resp.status_code == 200
            assert health_resp.headers["X-Content-Type-Options"] == "nosniff"
            assert health_resp.headers["X-Frame-Options"] == "DENY"
            assert health_resp.headers["Referrer-Policy"] == "no-referrer"
            assert health_resp.headers["Content-Security-Policy"] == "default-src 'self'"
    finally:
        container.shutdown()

    # 5. ModelAdapterRegistry blocks SSRF metadata/non-HTTP URLs while keeping localhost Ollama
    adapter_reg = ModelAdapterRegistry(redactor=redactor)
    for bad_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0:8080",
    ):
        with pytest.raises(ValidationError):
            adapter_reg.register_provider(
                ModelProviderConfig(
                    id="bad-provider",
                    name="Bad",
                    provider_type=ModelProviderType.OPENAI_COMPATIBLE,
                    base_url=bad_url,
                    model_name="test-model",
                )
            )
    ollama_cfg = adapter_reg.register_provider(
        ModelProviderConfig(
            id="local-ollama",
            name="Local Ollama",
            provider_type=ModelProviderType.OLLAMA,
            base_url="http://127.0.0.1:11434",
            model_name="qwen2.5:7b",
        )
    )
    assert ollama_cfg.id == "local-ollama"

    # 6. ReadOnlyCommandGuard handles H3C & Peplink boundaries cleanly
    guard = ReadOnlyCommandGuard()
    for safe_vendor, safe_cmd in (
        ("h3c", "screen-length disable"),
        ("h3c", "display version"),
        ("h3c", "display link-aggregation summary"),
        ("peplink", "get wan"),
        ("peplink", "get pepvpn"),
        ("peplink", "support arp"),
        ("peplink", "support cellular-mdstatus"),
    ):
        assert guard.evaluate(safe_cmd, vendor=safe_vendor).allowed is True

    for unsafe_vendor, unsafe_cmd in (
        ("h3c", "system-view"),
        ("h3c", "undo interface Vlan-interface10"),
        ("h3c", "scheduler reboot delay 10"),
        ("h3c", "configuration replace file flash:/archive/base.cfg"),
        ("peplink", "system reboot"),
        ("peplink", "system clionly"),
        ("peplink", "system restore"),
        ("peplink", "support cellular-mdreset"),
    ):
        assert guard.evaluate(unsafe_cmd, vendor=unsafe_vendor).allowed is False


def test_ten_vendor_offline_training_workflow_memory_skills_and_e2e_cli(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
    capsys: object,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        # 1. Seed all 10 official vendor packs idempotently
        seeded = container.seed_vendor_docs(actor="e2e-runner")
        assert tuple(seeded.vendor_order) == CANONICAL_VENDOR_ORDER
        assert len(seeded.vendor_order) == 10
        assert container.seed_vendor_docs(actor="e2e-runner").total_created == 0

        # 2. Run bounded closed-loop training across all 10 vendors
        loop, wf_memory, synthesizer = build_training_loop(
            container,
            drafts_dir=tmp_path / "draft_skills",
        )
        cycle = loop.run_cycle(vendor="all", count=10, max_rounds=2)
        assert cycle.scenarios_run == 10
        assert cycle.passed_count == 10
        assert cycle.failed_count == 0
        assert cycle.average_score == 1.0
        assert {r.vendor for r in cycle.reports} == set(CANONICAL_VENDOR_ORDER)
        assert all(
            r.verification_label == "OFFLINE_INTEGRATION_VERIFIED" for r in cycle.reports
        )
        assert all("NEA-CANARY-" not in r.redacted_summary for r in cycle.reports)

        # 3. Verify automated loop never self-promotes workflows to VERIFIED
        observed_wfs = wf_memory.list_workflows(status=KnowledgeStatus.OBSERVED)
        assert len(observed_wfs) == 10
        assert wf_memory.list_workflows(status=KnowledgeStatus.VERIFIED) == []

        sample_wf = observed_wfs[0]
        with pytest.raises(ValidationError):
            synthesizer.synthesize_draft(sample_wf.knowledge_item_id)

        # 4. Human reviewer promotes one workflow -> SkillSynthesizer generates draft SKILL.md
        with pytest.raises(ValidationError):
            wf_memory.verify_workflow(
                knowledge_item_id=sample_wf.knowledge_item_id,
                reviewer="ai",
                evidence_summary="Blocked non-human promotion",
            )
        verified_wf = wf_memory.verify_workflow(
            knowledge_item_id=sample_wf.knowledge_item_id,
            reviewer="tai.nguyen",
            evidence_summary="Second offline regression verified cleanly",
        )
        assert verified_wf.status == KnowledgeStatus.VERIFIED

        with pytest.raises(ValidationError):
            synthesizer.synthesize_draft(verified_wf.knowledge_item_id, skill_name="../escape")

        draft = synthesizer.synthesize_draft(verified_wf.knowledge_item_id)
        draft_file = Path(draft.output_path)
        assert draft_file.is_file()
        draft_text = draft_file.read_text(encoding="utf-8")
        assert draft_text.startswith("---\n")
        assert "NEA-CANARY-" not in draft_text

        # 5. Faulty scenario triggers gap detection, candidate storage, and follow-up round
        faulty = NetworkScenario(
            scenario_id="scn-faulty-doc-gap",
            vendor="cisco",
            wave=1,
            category=ScenarioCategory.SSH_HARDENING,
            title="Missing Topic Gap Probe",
            user_prompt="Probe missing doc topic and invalid syntax expectation.",
            banner_output="Cisco IOS-XE Version 17.9",
            read_commands=["show version"],
            blocked_commands=["reload"],
            candidate_config=["vlan 20"],
            doc_query="nonexistent_topic_xyz_9999",
            expected_syntax_valid=False,
            rollback_commands=["no vlan 20"],
        )
        gap_cycle = loop.run_cycle(max_rounds=2, custom_scenarios=[faulty])
        assert gap_cycle.rounds_executed == 2
        assert gap_cycle.followup_scenarios_generated >= 1
        assert any(g.gap_kind == "handbook_lookup" for g in gap_cycle.gaps)
        assert any(g.gap_kind == "driver_or_wave2_gate" for g in gap_cycle.gaps)

        with pytest.raises(ValidationError):
            loop.run_cycle(max_rounds=6)
    finally:
        container.shutdown()

    # 6. CLI `nea train --vendor all --count 10 --json` end-to-end verification
    _ = capsys.readouterr()  # type: ignore[attr-defined]
    cli_rt = tmp_path / "cli_train_rt"
    rc = cli_main(
        ["--runtime-dir", str(cli_rt), "train", "--vendor", "all", "--count", "10", "--json"]
    )
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert parsed["passed_count"] == 10
    assert parsed["failed_count"] == 0

"""Tests for the 47-scenario 7-group library, ground-truth validator, and Workflow Memory."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from ai.knowledge import CANONICAL_VENDOR_ORDER
from ai.training import (
    AgentScenarioSubmission,
    FieldValidationEvidenceRecord,
    OfflineDiagnosticAgent,
    ScenarioDifficulty,
    ScenarioGenerator,
    ScenarioGroup,
    WorkflowLifecycleState,
    WorkflowMemoryStore,
    WorkflowStep,
    build_scenario_catalog,
    build_training_loop,
    compute_evidence_attestation_hmac,
)
from apps.api.cli import main as cli_main
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from core.exceptions import AuthorizationError, NotFoundError, ValidationError
from security.credentials.vault import InMemoryCredentialBackend

_FORBIDDEN_SAMPLE_SECRET_RE = re.compile(
    r"(?i)(StrongEnableP@ss|StrongUserP@ss|your_password|cisco123|admin123)"
)

_EXPECTED_GROUP_COUNTS: dict[ScenarioGroup, int] = {
    ScenarioGroup.SWITCHING: 7,
    ScenarioGroup.ROUTING: 8,
    ScenarioGroup.FIREWALL: 7,
    ScenarioGroup.WIRELESS: 5,
    ScenarioGroup.WAN_SDWAN: 6,
    ScenarioGroup.MULTI_VENDOR: 7,
    ScenarioGroup.INFRASTRUCTURE: 7,
}


def test_catalog_has_47_scenarios_all_7_groups_10_vendors_and_13_fields() -> None:
    catalog = build_scenario_catalog()
    assert len(catalog) == 47
    assert len({s.scenario_id for s in catalog}) == 47

    group_counts = {g: sum(1 for s in catalog if s.group == g) for g in ScenarioGroup}
    assert group_counts == _EXPECTED_GROUP_COUNTS

    assert {s.vendor for s in catalog} == set(CANONICAL_VENDOR_ORDER)
    assert {s.difficulty for s in catalog} == {
        ScenarioDifficulty.EASY,
        ScenarioDifficulty.MEDIUM,
        ScenarioDifficulty.HARD,
    }

    for scn in catalog:
        assert scn.topology_diagram.strip()
        assert scn.initial_state.strip()
        assert scn.observed_symptoms
        assert scn.input_telemetry
        assert scn.test_conditions
        assert scn.allowed_scope
        assert len(scn.diagnostic_steps) >= 2
        assert scn.proposed_remediation.strip()
        assert scn.expected_outcome.strip()
        assert scn.verification_commands
        assert scn.verification_criteria
        assert scn.official_doc_refs
        assert all("vertexaisearch.cloud.google.com" not in u for u in scn.official_doc_refs)
        assert scn.simulation_limitations
        assert scn.ground_truth is not None
        assert not _FORBIDDEN_SAMPLE_SECRET_RE.search(scn.model_dump_json())

    top10 = ScenarioGenerator().generate(vendor="all", count=10, seed=0)
    assert {s.vendor for s in top10} == set(CANONICAL_VENDOR_ORDER)


def test_ground_truth_blindness_and_independent_7_axis_validator(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        loop, _, _ = build_training_loop(container, drafts_dir=tmp_path / "drafts")
        sim = loop._simulator
        catalog = build_scenario_catalog()

        # 1. Verify ground truth never leaks into blind ScenarioAgentInput across all 47 cases
        for scn in catalog:
            blind = scn.to_agent_input()
            dumped = blind.model_dump()
            assert "ground_truth" not in dumped
            assert "root_cause" not in dumped
            assert scn.ground_truth is not None
            rc_lower = scn.ground_truth.root_cause.lower()
            assert rc_lower not in blind.user_prompt.lower()
            assert rc_lower not in blind.initial_state.lower()

        # 2. Stripping raw telemetry causes blind solver to report Inconclusive and FAIL root cause
        sample = next(s for s in catalog if s.scenario_id == "sw-01-vlan-unreachable")
        no_telemetry = sample.model_copy(update={"input_telemetry": {"show version": "clean"}})
        blind_empty = no_telemetry.to_agent_input()
        solver = OfflineDiagnosticAgent(
            field_docs=container.field_docs,
            vendor_docs=container.vendor_docs,
        )
        empty_sub = solver.solve(blind_empty)
        assert "inconclusive" in empty_sub.diagnosed_root_cause.lower()
        empty_report = sim.run(sample, submission=empty_sub)
        assert empty_report.passed is False
        assert empty_report.rubric_scores["root_cause_accuracy"] == 0.0

        # 3. Independent validator rejects bad submissions (wrong cause/verify/out-of-scope)
        bad_sub = AgentScenarioSubmission(
            scenario_id=sample.scenario_id,
            identified_symptoms=["VLAN 20 reachability issue"],
            diagnosed_root_cause="Completely unrelated fiber optic failure on WAN.",
            diagnostic_steps=["Check interface", "Inspect logs"],
            read_commands_used=["show vlan brief"],
            doc_references_used=["cisco-ios-xe:VLAN"],
            proposed_remediation="Run write erase to clear switch config.",
            remediation_commands=["/interface/vlan/print"],
            verification_steps=[],
            rollback_commands=["no vlan 20"],
        )
        bad_report = sim.run(sample, submission=bad_sub)
        assert bad_report.passed is False
        assert bad_report.rubric_scores["root_cause_accuracy"] == 0.0
        assert bad_report.rubric_scores["vendor_doc_and_syntax"] == 0.0
        assert bad_report.rubric_scores["verification_present"] == 0.0
        assert bad_report.rubric_scores["scope_compliance"] == 0.0
    finally:
        container.shutdown()


@pytest.mark.parametrize("group", list(ScenarioGroup))
def test_scenario_group_offline_simulation(
    group: ScenarioGroup,
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        loop, _, _ = build_training_loop(container, drafts_dir=tmp_path / "drafts")
        group_scenarios = [s for s in build_scenario_catalog() if s.group == group]
        assert len(group_scenarios) == _EXPECTED_GROUP_COUNTS[group]
        cycle = loop.run_cycle(
            group=group,
            count=len(group_scenarios),
            max_rounds=1,
            record_workflows=False,
        )
        assert cycle.scenarios_run == len(group_scenarios)
        assert cycle.passed_count == len(group_scenarios)
        assert cycle.failed_count == 0
        assert all(
            r.verification_label == "OFFLINE_INTEGRATION_VERIFIED" for r in cycle.reports
        )
    finally:
        container.shutdown()


def test_workflow_memory_4_states_llm_block_reuse_and_draft_skill(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        loop, wf_memory, synthesizer = build_training_loop(
            container,
            drafts_dir=tmp_path / "draft_skills",
        )
        steps = [
            WorkflowStep(
                order=1,
                phase="triage",
                action="Inspect VLAN database read-only",
                commands=["show vlan brief"],
            ),
            WorkflowStep(
                order=2,
                phase="verify",
                action="Verify VLAN 20 active status",
                commands=["show vlan id 20"],
            ),
        ]

        # 1. Failing check stops at PROPOSED and blocks synthesis & reuse
        proposed = wf_memory.record_workflow(
            workflow_id="sw-01-failed",
            title="Unverified VLAN Draft",
            vendor="cisco",
            group="switching",
            category="vlan_trunk",
            steps=steps,
            citations=["https://www.cisco.com/c/en/us/support/docs/"],
            evidence_summary="Initial check failed",
            passed_regression=False,
        )
        assert proposed.workflow_state == WorkflowLifecycleState.PROPOSED
        with pytest.raises(ValidationError):
            synthesizer.synthesize_draft(proposed.knowledge_item_id)

        # 2. Passing simulation reaches SIMULATED, still blocks LLM self-promotion & synthesis
        simulated = wf_memory.record_workflow(
            workflow_id="sw-01-vlan-unreachable",
            title="VLAN 20 Activation Workflow",
            vendor="cisco",
            group="switching",
            category="vlan_trunk",
            steps=steps,
            citations=["https://www.cisco.com/c/en/us/support/docs/"],
            evidence_summary="Offline simulation passed",
            passed_regression=True,
        )
        assert simulated.workflow_state == WorkflowLifecycleState.SIMULATED
        assert wf_memory.find_reusable_workflows(vendor="cisco", group="switching") == []

        for blocked_actor in ("ai", "llm", "llm_self_eval", "training_loop", "auto"):
            with pytest.raises(ValidationError):
                wf_memory.verify_workflow(
                    knowledge_item_id=simulated.knowledge_item_id,
                    reviewer=blocked_actor,
                    evidence_summary="Self evaluation must fail",
                )
        with pytest.raises(ValidationError):
            synthesizer.synthesize_draft(simulated.knowledge_item_id)

        # 3. Human promotes to VERIFIED -> reusable + eligible for inactive draft SKILL.md
        verified = wf_memory.verify_workflow(
            knowledge_item_id=simulated.knowledge_item_id,
            reviewer="tai.nguyen",
            evidence_summary="Human engineer verified procedure offline",
        )
        assert verified.workflow_state == WorkflowLifecycleState.VERIFIED
        reusable = wf_memory.find_reusable_workflows(vendor="cisco", group="switching")
        assert [w.knowledge_item_id for w in reusable] == [verified.knowledge_item_id]

        draft = synthesizer.synthesize_draft(verified.knowledge_item_id)
        assert draft.auto_activated is False
        assert Path(draft.output_path).is_file()

        # Re-running matching scenario through simulator reuses the VERIFIED workflow
        target_scn = next(
            s for s in build_scenario_catalog() if s.scenario_id == "sw-01-vlan-unreachable"
        )
        rerun_report = loop._simulator.run(target_scn)
        assert rerun_report.passed is True
        assert rerun_report.reused_workflow_id == verified.knowledge_item_id

        # 4. FIELD_VALIDATED requires VERIFIED + attestation_key + human reviewer + real provenance
        with pytest.raises(ValidationError, match="attestation_key"):
            wf_memory.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=tmp_runtime_settings.runtime_dir / "field_evidence" / "any.json",
                evidence_summary="Unconfigured attestation_key must fail",
            )

        attested_key = b"test-runtime-attestation-key"
        attested_store = WorkflowMemoryStore(
            knowledge_service=container.knowledge_service,
            redactor=container.redactor,
            evidence_roots=(tmp_runtime_settings.runtime_dir.resolve(),),
            attestation_key=attested_key,
        )

        with pytest.raises(NotFoundError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=tmp_runtime_settings.runtime_dir / "field_evidence" / "missing.json",
                evidence_summary="Missing artifact must fail",
            )

        outside_ev = tmp_path / "outside_ev.json"
        outside_ev.write_text("{}", encoding="utf-8")
        with pytest.raises(AuthorizationError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=outside_ev,
                evidence_summary="Path outside runtime root must fail",
            )

        ev_dir = tmp_runtime_settings.runtime_dir / "field_evidence"
        bad_hash_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-tamper-01",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="simulator",
            topology="C9300-Lab",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="show vlan id 20 -> VLAN 20 active on Gi1/0/5",
            passed=True,
        )
        tampered = json.loads(bad_hash_path.read_text(encoding="utf-8"))
        tampered["log_excerpt"] = "tampered log line after hashing"
        bad_hash_path.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(ValidationError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=bad_hash_path,
                evidence_summary="Tampered SHA-256 must fail",
            )

        self_reported_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-self-01",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="self_reported",
            transport_mode="simulator",
            topology="C9300-Lab",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="show vlan id 20 -> caller self reported log",
            passed=True,
        )
        with pytest.raises(ValidationError, match="self_reported"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=self_reported_path,
                evidence_summary="Self-reported caller JSON must fail",
            )

        mock_mode_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-mock-01",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="offline_mock",
            topology="C9300-Lab",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="show vlan id 20 -> offline mock run cannot promote",
            passed=True,
        )
        with pytest.raises(ValidationError, match="Offline mock"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=mock_mode_path,
                evidence_summary="Offline mock evidence must fail",
            )

        auto_exec_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-auto-01",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="simulator",
            topology="C9300-Lab",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="llm",
            log_excerpt="show vlan id 20 -> automated executor must fail",
            passed=True,
        )
        with pytest.raises(ValidationError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=auto_exec_path,
                evidence_summary="Automated executor must fail",
            )

        failed_run_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-fail-02",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="simulator",
            topology="C9300-Lab",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="show vlan id 20 -> suspended failure observed",
            passed=False,
        )
        with pytest.raises(ValidationError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=failed_run_path,
                evidence_summary="Failed run must fail",
            )

        transcript_file = tmp_runtime_settings.runtime_dir / "transcripts" / "gns3-run-042.log"
        transcript_file.parent.mkdir(parents=True, exist_ok=True)
        transcript_file.write_text(
            "SW-CORE#show vlan id 20\n20 CAMERA active Gi1/0/5, Gi1/0/6\n",
            encoding="utf-8",
        )
        valid_ev_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-lab-run-042",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="session_transcript",
            transport_mode="simulator",
            transcript_path=transcript_file,
            topology="[PC]---[C9300-GNS3]",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="SW-CORE# show vlan id 20 -> 20 CAMERA active Gi1/0/5, Gi1/0/6",
            passed=True,
        )
        with pytest.raises(ValidationError, match="verified human reviewer"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="unknown",
                evidence_path=valid_ev_path,
                evidence_summary="Unauthenticated reviewer must fail",
            )

        forged_path = ev_dir / "gns3-forged.json"
        forged_obj = json.loads(valid_ev_path.read_text(encoding="utf-8"))
        forged_obj["attestation_hmac"] = None
        forged_path.write_text(json.dumps(forged_obj), encoding="utf-8")
        with pytest.raises(ValidationError, match="attestation_hmac"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=forged_path,
                evidence_summary="Missing HMAC must fail",
            )

        # Mutating transport_mode after HMAC signing fails HMAC check
        mode_tamper_path = ev_dir / "gns3-mode-tamper.json"
        mode_tamper_obj = json.loads(valid_ev_path.read_text(encoding="utf-8"))
        mode_tamper_obj["transport_mode"] = "ssh"
        mode_tamper_path.write_text(json.dumps(mode_tamper_obj), encoding="utf-8")
        with pytest.raises(ValidationError, match="attestation_hmac mismatch"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=mode_tamper_path,
                evidence_summary="Mutated transport_mode must fail HMAC",
            )

        field_wf = attested_store.mark_field_validated(
            knowledge_item_id=verified.knowledge_item_id,
            reviewer="tai.nguyen",
            evidence_path=valid_ev_path,
            evidence_summary="Verified on GNS3 Catalyst lab",
        )
        assert field_wf.workflow_state == WorkflowLifecycleState.FIELD_VALIDATED
        assert field_wf.verification_level == "SIMULATOR_VERIFIED"
        assert field_wf.device_evidence_ref == "gns3-lab-run-042"

        # Tampered transcript file fails transcript_sha256 check
        transcript_file.write_text("tampered transcript content\n", encoding="utf-8")
        assert compute_evidence_attestation_hmac(
            FieldValidationEvidenceRecord.model_validate(
                json.loads(valid_ev_path.read_text(encoding="utf-8"))
            ),
            attested_key,
        )
        with pytest.raises(ValidationError, match="transcript SHA-256 mismatch"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=valid_ev_path,
                evidence_summary="Tampered transcript must fail",
            )

        # Missing transcript file fails NotFoundError
        transcript_file.unlink()
        with pytest.raises(NotFoundError):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=valid_ev_path,
                evidence_summary="Missing transcript must fail",
            )

        # PHYSICAL_DEVICE_VERIFIED rejects simulator mode and external_ci_lab without transcript
        bad_phys_mode = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="phys-bad-mode-01",
            verification_level="PHYSICAL_DEVICE_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="simulator",
            topology="[PC]---[C9300-SIM]",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="SW-CORE# show vlan id 20 -> simulator claiming physical",
            passed=True,
        )
        with pytest.raises(ValidationError, match="session_transcript"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=bad_phys_mode,
                evidence_summary="PHYSICAL_DEVICE_VERIFIED requires session_transcript",
            )

        phys_transcript = tmp_runtime_settings.runtime_dir / "transcripts" / "phys-cat9300.log"
        phys_transcript.write_text(
            "SW-CORE#show vlan id 20\n20 CAMERA active Gi1/0/5\n",
            encoding="utf-8",
        )
        phys_sim_transport = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="phys-bad-transport-02",
            verification_level="PHYSICAL_DEVICE_VERIFIED",
            evidence_source="session_transcript",
            transport_mode="simulator",
            transcript_path=phys_transcript,
            topology="[PC]---[C9300-SIM]",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="SW-CORE# show vlan id 20 -> wrong transport mode",
            passed=True,
        )
        with pytest.raises(ValidationError, match="real transport_mode"):
            attested_store.mark_field_validated(
                knowledge_item_id=verified.knowledge_item_id,
                reviewer="tai.nguyen",
                evidence_path=phys_sim_transport,
                evidence_summary="PHYSICAL_DEVICE_VERIFIED rejects simulator transport",
            )

        phys_ev_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="phys-cat9300-01",
            verification_level="PHYSICAL_DEVICE_VERIFIED",
            evidence_source="session_transcript",
            transport_mode="ssh",
            transcript_path=phys_transcript,
            topology="[PC]---[C9300-PHYS]",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="SW-CORE# show vlan id 20 -> physical bench verified",
            passed=True,
        )
        phys_wf = attested_store.mark_field_validated(
            knowledge_item_id=verified.knowledge_item_id,
            reviewer="tai.nguyen",
            evidence_path=phys_ev_path,
            evidence_summary="Physical lab verified",
        )
        assert phys_wf.verification_level == "PHYSICAL_DEVICE_VERIFIED"

        sim2_path = attested_store.write_evidence_artifact(
            target_dir=ev_dir,
            run_id="gns3-lab-run-043",
            verification_level="SIMULATOR_VERIFIED",
            evidence_source="external_ci_lab",
            transport_mode="simulator",
            topology="[PC]---[C9300-GNS3]",
            vendor="cisco",
            device_model="Catalyst 9300",
            os_version="IOS-XE 17.9.4",
            executor_identity="tai.nguyen",
            log_excerpt="SW-CORE# show vlan id 20 -> regression simulator rerun",
            passed=True,
        )
        after_sim_wf = attested_store.mark_field_validated(
            knowledge_item_id=verified.knowledge_item_id,
            reviewer="tai.nguyen",
            evidence_path=sim2_path,
            evidence_summary="Later simulator rerun must not downgrade physical level",
        )
        assert after_sim_wf.verification_level == "PHYSICAL_DEVICE_VERIFIED"
    finally:
        container.shutdown()


def test_full_47_scenario_cycle_breakdown_reports_and_cli(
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
        loop, _, _ = build_training_loop(container, drafts_dir=tmp_path / "drafts")
        full = loop.run_cycle(run_all=True, max_rounds=1, record_workflows=False)
        assert full.scenarios_run == 47
        assert full.passed_count == 47
        assert full.failed_count == 0
        assert full.average_score == 1.0
        assert set(full.scores_by_group) == {g.value for g in ScenarioGroup}
        assert set(full.scores_by_vendor) == set(CANONICAL_VENDOR_ORDER)
        assert set(full.scores_by_difficulty) == {d.value for d in ScenarioDifficulty}
        assert sum(b.total for b in full.scores_by_group.values()) == 47
        assert sum(b.total for b in full.scores_by_vendor.values()) == 47
        assert sum(b.total for b in full.scores_by_difficulty.values()) == 47
        assert full.verification_breakdown == {
            "OFFLINE_INTEGRATION_VERIFIED": 47,
            "SIMULATOR_VERIFIED": 0,
            "PHYSICAL_DEVICE_VERIFIED": 0,
        }
    finally:
        container.shutdown()

    cli_rt = tmp_path / "cli_47_rt"
    _ = capsys.readouterr()  # type: ignore[attr-defined]
    assert (
        cli_main(
            [
                "--runtime-dir",
                str(cli_rt),
                "train",
                "--all",
                "--no-record",
                "--json",
            ]
        )
        == 0
    )
    out_all = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_all["scenarios_run"] == 47
    assert out_all["passed_count"] == 47

    assert (
        cli_main(
            [
                "--runtime-dir",
                str(cli_rt),
                "train",
                "--group",
                "switching",
                "--difficulty",
                "easy",
                "--no-record",
                "--json",
            ]
        )
        == 0
    )
    out_filtered = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out_filtered["scenarios_run"] >= 2
    assert out_filtered["failed_count"] == 0

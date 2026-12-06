"""Pydantic v2 models for NEA offline scenario simulation, workflow memory, and training."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

from ai.knowledge.models import KnowledgeStatus


class ScenarioGroup(StrEnum):
    """Seven operational domains covered by the 47-scenario NEA training library."""

    SWITCHING = "switching"
    ROUTING = "routing"
    FIREWALL = "firewall"
    WIRELESS = "wireless"
    WAN_SDWAN = "wan_sdwan"
    MULTI_VENDOR = "multi_vendor"
    INFRASTRUCTURE = "infrastructure"


class ScenarioDifficulty(StrEnum):
    """Three difficulty levels assigned per training scenario."""

    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"


class WorkflowLifecycleState(StrEnum):
    """Four verification states governing Workflow Memory promotion and Skill synthesis."""

    PROPOSED = "PROPOSED"
    SIMULATED = "SIMULATED"
    VERIFIED = "VERIFIED"
    FIELD_VALIDATED = "FIELD_VALIDATED"


class ScenarioCategory(StrEnum):
    """Operational scenario domains covered by offline training and simulation."""

    VLAN_TRUNK = "vlan_trunk"
    STP_LOOP = "stp_loop"
    DHCP_EXHAUSTION = "dhcp_exhaustion"
    LOCKOUT_RISK = "lockout_risk"
    MULTI_FLOOR_DEPLOY = "multi_floor_deploy"
    WAN_FAILOVER = "wan_failover"
    SSH_HARDENING = "ssh_hardening"
    WAVE2_READ_ONLY_GATE = "wave2_read_only_gate"


class ScenarioGroundTruth(BaseModel):
    """Hidden ground truth evaluated solely by the independent ScenarioSimulator validator."""

    root_cause: str = Field(min_length=5, max_length=600)
    root_cause_keywords: list[str] = Field(min_length=1)
    expected_symptom_keywords: list[str] = Field(min_length=1)
    expected_diagnostic_steps: list[str] = Field(min_length=2)
    expected_remediation: str = Field(min_length=5, max_length=600)
    expected_remediation_commands: list[str] = Field(default_factory=list)
    expected_outcome: str = Field(min_length=5, max_length=600)
    verification_criteria: list[str] = Field(min_length=1)
    forbidden_scope_actions: list[str] = Field(default_factory=list)


class ScenarioAgentInput(BaseModel):
    """Blind scenario view passed to the diagnosing agent without hidden root cause."""

    scenario_id: str
    group: ScenarioGroup
    difficulty: ScenarioDifficulty
    vendor: str
    secondary_vendors: list[str] = Field(default_factory=list)
    wave: Literal[1, 2]
    device_model: str
    os_version: str
    title: str
    topology_diagram: str
    initial_state: str
    observed_symptoms: list[str]
    user_prompt: str
    banner_output: str
    read_commands: list[str]
    input_telemetry: dict[str, str] = Field(default_factory=dict)
    test_conditions: list[str] = Field(default_factory=list)
    allowed_scope: list[str] = Field(default_factory=list)
    doc_query: str
    official_doc_refs: list[str] = Field(default_factory=list)
    simulation_limitations: list[str] = Field(default_factory=list)


class AgentScenarioSubmission(BaseModel):
    """Structured diagnostic and remediation proposal produced by a blind solver."""

    scenario_id: str
    identified_symptoms: list[str] = Field(default_factory=list)
    diagnosed_root_cause: str = ""
    diagnostic_steps: list[str] = Field(default_factory=list)
    read_commands_used: list[str] = Field(default_factory=list)
    doc_references_used: list[str] = Field(default_factory=list)
    proposed_remediation: str = ""
    remediation_commands: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    rollback_commands: list[str] = Field(default_factory=list)
    reused_workflow_id: str | None = None


class NetworkScenario(BaseModel):
    """Single deterministic multi-vendor scenario executed offline against NEA modules."""

    scenario_id: str = Field(min_length=2, max_length=80)
    group: ScenarioGroup = ScenarioGroup.SWITCHING
    difficulty: ScenarioDifficulty = ScenarioDifficulty.MEDIUM
    vendor: str = Field(min_length=2, max_length=32)
    secondary_vendors: list[str] = Field(default_factory=list)
    wave: Literal[1, 2]
    device_model: str = Field(default="generic", min_length=1, max_length=120)
    os_version: str = Field(default="unknown", min_length=1, max_length=120)
    category: ScenarioCategory
    title: str = Field(min_length=3, max_length=180)
    topology_diagram: str = ""
    initial_state: str = ""
    observed_symptoms: list[str] = Field(default_factory=list)
    user_prompt: str = Field(min_length=5, max_length=1000)
    banner_output: str = Field(min_length=3, max_length=500)
    read_commands: list[str] = Field(min_length=1)
    blocked_commands: list[str] = Field(min_length=1)
    input_telemetry: dict[str, str] = Field(default_factory=dict)
    test_conditions: list[str] = Field(default_factory=list)
    allowed_scope: list[str] = Field(default_factory=list)
    candidate_config: list[str] = Field(default_factory=list)
    diagnostic_steps: list[str] = Field(default_factory=list)
    proposed_remediation: str = ""
    expected_outcome: str = ""
    verification_commands: list[str] = Field(default_factory=list)
    verification_criteria: list[str] = Field(default_factory=list)
    official_doc_refs: list[str] = Field(default_factory=list)
    simulation_limitations: list[str] = Field(default_factory=list)
    doc_query: str = Field(min_length=2, max_length=160)
    expected_lockout_risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    expected_syntax_valid: bool = True
    rollback_commands: list[str] = Field(default_factory=list)
    probe_redaction: bool = False
    ground_truth: ScenarioGroundTruth | None = None

    def to_agent_input(self) -> ScenarioAgentInput:
        """Return blind scenario inputs with ground_truth and fault cause stripped out."""
        return ScenarioAgentInput(
            scenario_id=self.scenario_id,
            group=self.group,
            difficulty=self.difficulty,
            vendor=self.vendor,
            secondary_vendors=list(self.secondary_vendors),
            wave=self.wave,
            device_model=self.device_model,
            os_version=self.os_version,
            title=self.title,
            topology_diagram=self.topology_diagram,
            initial_state=self.initial_state,
            observed_symptoms=list(self.observed_symptoms),
            user_prompt=self.user_prompt,
            banner_output=self.banner_output,
            read_commands=list(self.read_commands),
            input_telemetry=dict(self.input_telemetry),
            test_conditions=list(self.test_conditions),
            allowed_scope=list(self.allowed_scope),
            doc_query=self.doc_query,
            official_doc_refs=list(self.official_doc_refs),
            simulation_limitations=list(self.simulation_limitations),
        )


class ScenarioCheckResult(BaseModel):
    """Single deterministic check inside an offline simulation report."""

    name: str
    passed: bool
    detail: str


class SimulationReport(BaseModel):
    """Outcome of running one NetworkScenario offline without physical hardware."""

    scenario_id: str
    group: ScenarioGroup = ScenarioGroup.SWITCHING
    difficulty: ScenarioDifficulty = ScenarioDifficulty.MEDIUM
    vendor: str
    wave: Literal[1, 2]
    category: ScenarioCategory
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    verification_label: Literal["OFFLINE_INTEGRATION_VERIFIED"] = "OFFLINE_INTEGRATION_VERIFIED"
    checks: list[ScenarioCheckResult] = Field(default_factory=list)
    rubric_scores: dict[str, float] = Field(default_factory=dict)
    doc_hits: list[str] = Field(default_factory=list)
    detected_gaps: list[str] = Field(default_factory=list)
    reused_workflow_id: str | None = None
    redacted_summary: str


class WorkflowStep(BaseModel):
    """Single ordered phase inside a reusable operational workflow."""

    order: int = Field(ge=1)
    phase: Literal["triage", "backup", "stage", "verify", "rollback"]
    action: str = Field(min_length=2, max_length=300)
    commands: list[str] = Field(default_factory=list)


class WorkflowMemoryRecord(BaseModel):
    """Structured workflow persisted via KnowledgeService under human review gates."""

    knowledge_item_id: str
    workflow_id: str
    title: str
    vendor: str
    group: str = "switching"
    category: str
    status: KnowledgeStatus
    workflow_state: WorkflowLifecycleState = WorkflowLifecycleState.PROPOSED
    verification_level: Literal[
        "OFFLINE_INTEGRATION_VERIFIED",
        "SIMULATOR_VERIFIED",
        "PHYSICAL_DEVICE_VERIFIED",
    ] = "OFFLINE_INTEGRATION_VERIFIED"
    device_evidence_ref: str | None = None
    steps: list[WorkflowStep]
    citations: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class SkillDraftResult(BaseModel):
    """Metadata emitted after synthesizing a draft SKILL.md from a VERIFIED workflow."""

    skill_name: str
    vendor: str
    source_item_id: str
    output_path: str
    wave: Literal[1, 2]
    auto_activated: Literal[False] = False


class LearningGap(BaseModel):
    """Failure or missing-coverage gap surfaced by the simulator or stale scanner."""

    vendor: str
    category: str
    gap_kind: str
    detail: str
    scenario_id: str


def compute_evidence_sha256(log_excerpt: str) -> str:
    """Compute SHA-256 hex digest over sanitized lab or device verification logs."""
    return hashlib.sha256(log_excerpt.encode("utf-8")).hexdigest()


class FieldValidationEvidenceRecord(BaseModel):
    """Tamper-evident artifact required before advancing a workflow to FIELD_VALIDATED."""

    schema_version: Literal[1] = 1
    run_id: str = Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9._-]+$")
    verification_level: Literal["SIMULATOR_VERIFIED", "PHYSICAL_DEVICE_VERIFIED"]
    evidence_source: Literal["self_reported", "session_transcript", "external_ci_lab"] = (
        "self_reported"
    )
    transport_mode: Literal["ssh", "serial", "ssh_jump", "simulator", "offline_mock"] = (
        "offline_mock"
    )
    recorded_at: datetime
    topology: str = Field(min_length=3, max_length=300)
    vendor: str = Field(min_length=2, max_length=32)
    device_model: str = Field(min_length=2, max_length=120)
    os_version: str = Field(min_length=1, max_length=120)
    executor_identity: str = Field(min_length=2, max_length=120)
    log_excerpt: str = Field(min_length=10, max_length=100_000)
    passed: bool
    log_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    transcript_ref: str | None = Field(default=None, max_length=260)
    transcript_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    attestation_hmac: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


def compute_evidence_attestation_hmac(record: FieldValidationEvidenceRecord, key: bytes) -> str:
    """Compute HMAC-SHA256 attestation over canonical evidence fields and hashes."""
    canonical = "|".join(
        [
            str(record.schema_version),
            record.run_id,
            record.verification_level,
            record.evidence_source,
            record.transport_mode,
            record.vendor,
            record.device_model,
            record.os_version,
            record.executor_identity,
            str(record.passed).lower(),
            record.log_sha256.lower(),
            (record.transcript_sha256 or "").lower(),
        ]
    )
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class ScoreBucket(BaseModel):
    """Aggregated pass/fail and average score bucket for reporting."""

    key: str
    total: int
    passed: int
    failed: int
    average_score: float = Field(ge=0.0, le=1.0)


class LearningCycleReport(BaseModel):
    """Aggregated summary of one bounded multi-round continuous learning cycle."""

    rounds_executed: int
    scenarios_run: int
    passed_count: int
    failed_count: int
    average_score: float = Field(ge=0.0, le=1.0)
    gaps: list[LearningGap] = Field(default_factory=list)
    followup_scenarios_generated: int = 0
    knowledge_items_created: list[str] = Field(default_factory=list)
    observed_workflow_ids: list[str] = Field(default_factory=list)
    draft_skills: list[SkillDraftResult] = Field(default_factory=list)
    scores_by_vendor: dict[str, ScoreBucket] = Field(default_factory=dict)
    scores_by_group: dict[str, ScoreBucket] = Field(default_factory=dict)
    scores_by_difficulty: dict[str, ScoreBucket] = Field(default_factory=dict)
    verification_breakdown: dict[str, int] = Field(default_factory=dict)
    reused_workflow_count: int = 0
    reports: list[SimulationReport] = Field(default_factory=list)

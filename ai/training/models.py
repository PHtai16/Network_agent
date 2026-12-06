"""Pydantic v2 models for NEA offline scenario simulation, workflow memory, and training."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

from ai.knowledge.models import KnowledgeStatus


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


class NetworkScenario(BaseModel):
    """Single deterministic multi-vendor scenario executed offline against NEA modules."""

    scenario_id: str = Field(min_length=2, max_length=80)
    vendor: str = Field(min_length=2, max_length=32)
    wave: Literal[1, 2]
    category: ScenarioCategory
    title: str = Field(min_length=3, max_length=180)
    user_prompt: str = Field(min_length=5, max_length=1000)
    banner_output: str = Field(min_length=3, max_length=500)
    read_commands: list[str] = Field(min_length=1)
    blocked_commands: list[str] = Field(min_length=1)
    candidate_config: list[str] = Field(default_factory=list)
    doc_query: str = Field(min_length=2, max_length=160)
    expected_lockout_risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    expected_syntax_valid: bool = True
    rollback_commands: list[str] = Field(default_factory=list)
    probe_redaction: bool = False


class ScenarioCheckResult(BaseModel):
    """Single deterministic check inside an offline simulation report."""

    name: str
    passed: bool
    detail: str


class SimulationReport(BaseModel):
    """Outcome of running one NetworkScenario offline without physical hardware."""

    scenario_id: str
    vendor: str
    wave: Literal[1, 2]
    category: ScenarioCategory
    passed: bool
    score: float = Field(ge=0.0, le=1.0)
    verification_label: Literal["OFFLINE_INTEGRATION_VERIFIED"] = "OFFLINE_INTEGRATION_VERIFIED"
    checks: list[ScenarioCheckResult] = Field(default_factory=list)
    doc_hits: list[str] = Field(default_factory=list)
    detected_gaps: list[str] = Field(default_factory=list)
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
    category: str
    status: KnowledgeStatus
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


class LearningGap(BaseModel):
    """Failure or missing-coverage gap surfaced by the simulator or stale scanner."""

    vendor: str
    category: str
    gap_kind: str
    detail: str
    scenario_id: str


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
    reports: list[SimulationReport] = Field(default_factory=list)

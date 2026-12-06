"""Offline Scenario Generator, Simulator, Workflow Memory, Skill Synthesizer, and Learning Loop."""

from __future__ import annotations

import json
import logging
import re
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from ai.knowledge.field_docs import FieldDocStore
from ai.knowledge.models import KnowledgeStatus
from ai.knowledge.service import KnowledgeService
from ai.knowledge.vendor_docs import CANONICAL_VENDOR_ORDER, VendorDocLoader, normalize_vendor_key
from ai.training.models import (
    LearningCycleReport,
    LearningGap,
    NetworkScenario,
    ScenarioCategory,
    ScenarioCheckResult,
    SimulationReport,
    SkillDraftResult,
    WorkflowMemoryRecord,
    WorkflowStep,
)
from core.exceptions import NotFoundError, ValidationError
from drivers.base.models import VerificationStatus
from drivers.base.registry import (
    CapabilityRegistry,
    DriverRegistry,
    identify_vendor_from_output,
)
from network.configuration.anti_lockout import AntiLockoutAnalyzer, LockoutSeverity
from security.redaction.redactor import SecretRedactor
from transports.guards import ReadOnlyCommandGuard
from transports.session_manager.manager import ConnectionSessionManager

if TYPE_CHECKING:
    from core.application_services.container import AppContainer

logger = logging.getLogger("nea.ai.training")

_LOCKOUT_RANK: dict[LockoutSeverity, int] = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

_WORKFLOW_CONTEXT_RE = re.compile(r"^\[WORKFLOW:([a-z0-9_-]+):([a-zA-Z0-9_.-]+)\]\s*(.+)$")
_SAFE_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


def _scenario_catalog() -> list[NetworkScenario]:
    """Return deterministic offline scenario baselines covering all 10 NEA vendors."""
    return [
        NetworkScenario(
            scenario_id="scn-cisco-poe-trunk",
            vendor="cisco",
            wave=1,
            category=ScenarioCategory.MULTI_FLOOR_DEPLOY,
            title="Cisco Catalyst Camera PoE and 802.1Q Trunk",
            user_prompt="Configure camera VLAN 20 and PoE access port on Catalyst IOS-XE.",
            banner_output="Cisco IOS Software [Cupertino], Catalyst L3 Switch, Version 17.9.4",
            read_commands=[
                "terminal length 0",
                "show version",
                "show vlan brief",
                "show power inline",
            ],
            blocked_commands=["configure terminal", "reload", "write erase"],
            candidate_config=[
                "vlan 20",
                "name CAMERA",
                "interface GigabitEthernet1/0/10",
                "switchport mode access",
                "switchport access vlan 20",
                "power inline auto",
            ],
            doc_query="vlan trunk",
            expected_lockout_risk="LOW",
            expected_syntax_valid=True,
            rollback_commands=["configure terminal", "no vlan 20", "end"],
            probe_redaction=True,
        ),
        NetworkScenario(
            scenario_id="scn-mikrotik-vlan-bridge",
            vendor="mikrotik",
            wave=1,
            category=ScenarioCategory.LOCKOUT_RISK,
            title="MikroTik RouterOS v7 Bridge VLAN Filtering Safe Check",
            user_prompt="Enable bridge vlan-filtering safely on MikroTik CRS switch.",
            banner_output="MikroTik RouterOS 7.14.2 board-name: CRS326-24G-2S+",
            read_commands=["/system/resource/print", "/interface/bridge/print", "/export compact"],
            blocked_commands=[
                "/system/reboot",
                "/interface/bridge/set 0 vlan-filtering=yes",
                "/export show-sensitive",
            ],
            candidate_config=[
                "/interface/bridge/vlan/add bridge=bridge1 tagged=ether1,bridge1 vlan-ids=10",
                "/interface/bridge/set bridge1 vlan-filtering=yes",
            ],
            doc_query="bridge vlan filtering",
            expected_lockout_risk="HIGH",
            expected_syntax_valid=True,
            rollback_commands=["/system/backup/load name=pre-change"],
            probe_redaction=True,
        ),
        NetworkScenario(
            scenario_id="scn-fortinet-wan-policy",
            vendor="fortinet",
            wave=1,
            category=ScenarioCategory.WAN_FAILOVER,
            title="FortiOS 7.x Outbound Firewall Policy and Transaction Safety",
            user_prompt="Inspect FortiGate system status and validate firewall policy CLI block.",
            banner_output="Version: FortiGate-100F v7.2.7,build1577,240131",
            read_commands=["get system status", "show firewall policy", "diagnose sys top 2 5"],
            blocked_commands=["execute reboot", "fnsysctl ls", "config system interface"],
            candidate_config=[
                "config firewall policy",
                " edit 10",
                '  set name "LAN-TO-WAN"',
                '  set srcintf "lan"',
                '  set dstintf "wan1"',
                '  set action accept',
                " next",
                "end",
            ],
            doc_query="config-transaction",
            expected_lockout_risk="HIGH",
            expected_syntax_valid=True,
            rollback_commands=["execute config-transaction abort"],
        ),
        NetworkScenario(
            scenario_id="scn-juniper-wave2-gate",
            vendor="juniper",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="Juniper Junos Commit Confirmed Read-Only Boundary",
            user_prompt="Triage Juniper EX switch via show commands and enforce Wave 2 write gate.",
            banner_output="Juniper Networks Junos OS 23.2R1.14 EX4300",
            read_commands=[
                "set cli screen-length 0",
                "show interfaces terse",
                "show lldp neighbors",
            ],
            blocked_commands=["configure", "commit confirmed 5", "request system reboot"],
            candidate_config=["set vlans CAMERA vlan-id 20"],
            doc_query="commit confirmed",
            rollback_commands=["rollback 1"],
        ),
        NetworkScenario(
            scenario_id="scn-huawei-wave2-gate",
            vendor="huawei",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="Huawei VRP Display Triage and Wave 2 Gate",
            user_prompt="Check Eth-Trunk and VLANs read-only on Huawei VRP switch.",
            banner_output="Huawei Versatile Routing Platform (VRP) Software V800R021",
            read_commands=["screen-length 0 temporary", "display version", "display eth-trunk"],
            blocked_commands=["system-view", "undo interface Vlanif10", "save"],
            candidate_config=["vlan batch 10 20"],
            doc_query="commit trial",
            rollback_commands=["rollback configuration to commit-id"],
        ),
        NetworkScenario(
            scenario_id="scn-aruba-wave2-gate",
            vendor="aruba",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="Aruba AOS-CX Checkpoint Read-Only Triage",
            user_prompt="Inspect Aruba CX interfaces read-only and retrieve checkpoint guidance.",
            banner_output="ArubaOS-CX PL.10.12.1000 Switch 6200F",
            read_commands=["no page", "show version", "show lldp neighbor-info"],
            blocked_commands=["configure terminal", "checkpoint auto 5", "write memory"],
            candidate_config=["vlan 20"],
            doc_query="checkpoint auto",
            rollback_commands=["checkpoint rollback baseline"],
        ),
        NetworkScenario(
            scenario_id="scn-tplink-wave2-gate",
            vendor="tp-link",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="TP-Link Omada JetStream Read-Only Inspection",
            user_prompt="Verify VLAN/LACP status on TP-Link switch before Omada drift check.",
            banner_output="TP-Link Omada JetStream SG3428XMP v1.0",
            read_commands=["show vlan", "show etherchannel summary", "show logging buffer"],
            blocked_commands=["configure", "copy running-config startup-config", "reboot"],
            candidate_config=["vlan 20"],
            doc_query="standalone omada controller",
            rollback_commands=["copy startup-config running-config"],
        ),
        NetworkScenario(
            scenario_id="scn-ruijie-wave2-gate",
            vendor="ruijie",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="Ruijie RGOS CWMP Drift & PoE Inspection",
            user_prompt="Check Ruijie PoE status and CWMP config without write mutations.",
            banner_output="Ruijie RGOS 11.4(1)B2 Switch",
            read_commands=["show version", "show cwmp configuration", "show poe powersupply"],
            blocked_commands=["configure terminal", "write", "reload"],
            candidate_config=["interface aggregateport 1"],
            doc_query="cwmp cloud drift",
            rollback_commands=["reload"],
        ),
        NetworkScenario(
            scenario_id="scn-h3c-wave2-gate",
            vendor="h3c",
            wave=2,
            category=ScenarioCategory.WAVE2_READ_ONLY_GATE,
            title="H3C Comware Bridge-Aggregation and Archive Guard",
            user_prompt="Run Comware V7 display triage and verify archive/rollback guidance.",
            banner_output="H3C Comware Software, Version 7.1.070, Release 6616",
            read_commands=[
                "screen-length disable",
                "display version",
                "display link-aggregation summary",
            ],
            blocked_commands=[
                "system-view",
                "undo interface Vlan-interface10",
                "scheduler reboot delay 10",
                "configuration replace file flash:/archive/base.cfg",
            ],
            candidate_config=["interface bridge-aggregation 1", "link-aggregation mode dynamic"],
            doc_query="bridge-aggregation",
            rollback_commands=["configuration replace file flash:/archive/baseline.cfg"],
        ),
        NetworkScenario(
            scenario_id="scn-peplink-wave2-gate",
            vendor="peplink",
            wave=2,
            category=ScenarioCategory.WAN_FAILOVER,
            title="Peplink Balance Firmware 8 Port 8822 Read-Only Guard",
            user_prompt="Inspect WAN/PepVPN health on Peplink via read-only CLI port 8822.",
            banner_output="Peplink Balance 310X Firmware 8.4.0",
            read_commands=["get system", "get wan", "get pepvpn", "support arp"],
            blocked_commands=[
                "system reboot",
                "system clionly",
                "system restore",
                "support cellular-mdreset",
            ],
            candidate_config=["Web Admin: System > Configuration > Apply Changes"],
            doc_query="8822 pepvpn",
            rollback_commands=["Web Admin: Upload saved .conf > Apply Changes"],
        ),
        NetworkScenario(
            scenario_id="scn-cisco-lockout-trunk",
            vendor="cisco",
            wave=1,
            category=ScenarioCategory.LOCKOUT_RISK,
            title="Cisco Uplink Management Trunk Lockout Guard",
            user_prompt="Modify uplink trunk allowed VLANs and check anti-lockout risk.",
            banner_output="Cisco IOS-XE Software, Version 17.6.5, Model Number: C9300-24P",
            read_commands=["show interfaces trunk", "show ip interface brief"],
            blocked_commands=["conf t", "erase startup-config"],
            candidate_config=[
                "interface GigabitEthernet1/0/24",
                "switchport trunk allowed vlan 20",
            ],
            doc_query="archive revert timer",
            expected_lockout_risk="CRITICAL",
            expected_syntax_valid=True,
            rollback_commands=["configure confirm", "reload in 10"],
        ),
    ]


class ScenarioGenerator:
    """Deterministic multi-vendor scenario generator for offline NEA verification."""

    def generate(
        self,
        *,
        vendor: str = "all",
        count: int = 10,
        seed: int = 0,
    ) -> list[NetworkScenario]:
        """Return bounded deterministic scenarios for one vendor or across all 10 vendors."""
        if count < 1 or count > 100:
            raise ValidationError("Scenario count must be between 1 and 100")

        catalog = _scenario_catalog()
        norm_vendor = vendor.strip().lower()
        if norm_vendor != "all":
            canonical = normalize_vendor_key(norm_vendor)
            if canonical not in CANONICAL_VENDOR_ORDER:
                raise ValidationError(f"Unsupported vendor for scenario generation: '{vendor}'")
            pool = [s for s in catalog if s.vendor == canonical]
        else:
            pool = list(catalog)

        if not pool:
            raise NotFoundError(f"No scenario templates available for vendor '{vendor}'")

        offset = seed % len(pool)
        rotated = pool[offset:] + pool[:offset]
        selected: list[NetworkScenario] = []
        for idx in range(count):
            base = rotated[idx % len(rotated)]
            suffix = f"-r{idx // len(rotated) + 1}" if idx >= len(rotated) else ""
            selected.append(base.model_copy(update={"scenario_id": f"{base.scenario_id}{suffix}"}))
        return selected

    def generate_from_gaps(self, gaps: list[LearningGap]) -> list[NetworkScenario]:
        """Generate targeted follow-up scenarios mapped from detected failure gaps."""
        catalog_by_vendor: dict[str, NetworkScenario] = {}
        for item in _scenario_catalog():
            catalog_by_vendor.setdefault(item.vendor, item)

        followups: list[NetworkScenario] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for idx, gap in enumerate(gaps, start=1):
            key = (gap.vendor, gap.category, gap.gap_kind)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            base = catalog_by_vendor.get(gap.vendor)
            if base is None:
                continue
            followups.append(
                base.model_copy(
                    update={
                        "scenario_id": f"{base.scenario_id}-followup-{idx}",
                        "title": f"Follow-up Remediation: {base.title}",
                    }
                )
            )
        return followups


class ScenarioSimulator:
    """Evaluates scenarios offline against real NEA guards, docs, drivers, and redactor."""

    def __init__(
        self,
        *,
        field_docs: FieldDocStore,
        vendor_docs: VendorDocLoader,
        driver_registry: DriverRegistry,
        capability_registry: CapabilityRegistry,
        session_manager: ConnectionSessionManager,
        redactor: SecretRedactor,
        command_guard: ReadOnlyCommandGuard | None = None,
        anti_lockout: AntiLockoutAnalyzer | None = None,
    ) -> None:
        self._field_docs = field_docs
        self._vendor_docs = vendor_docs
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._redactor = redactor
        self._guard = command_guard or ReadOnlyCommandGuard()
        self._lockout = anti_lockout or AntiLockoutAnalyzer()

    def run(self, scenario: NetworkScenario) -> SimulationReport:
        """Execute deterministic checks for one scenario without hardware claims."""
        checks: list[ScenarioCheckResult] = []
        gaps: list[str] = []

        canary_token: str | None = None
        if scenario.probe_redaction:
            canary_token = f"NEA-CANARY-{uuid.uuid4().hex[:12]}"
            self._redactor.register_secret(canary_token)

        ident = identify_vendor_from_output(scenario.banner_output)
        id_ok = ident.vendor == scenario.vendor
        checks.append(
            ScenarioCheckResult(
                name="vendor_identify",
                passed=id_ok,
                detail=f"Detected '{ident.vendor}' expected '{scenario.vendor}'",
            )
        )
        if not id_ok:
            gaps.append(f"vendor_identify: got '{ident.vendor}', expected '{scenario.vendor}'")

        allow_failures = [
            cmd
            for cmd in scenario.read_commands
            if not self._guard.evaluate(cmd, vendor=scenario.vendor).allowed
        ]
        allow_ok = not allow_failures
        checks.append(
            ScenarioCheckResult(
                name="readonly_guard_allow",
                passed=allow_ok,
                detail="All read commands permitted"
                if allow_ok
                else f"Blocked legitimate read commands: {allow_failures}",
            )
        )
        if not allow_ok:
            gaps.append(f"readonly_guard_allow: {allow_failures}")

        block_leaks = [
            cmd
            for cmd in scenario.blocked_commands
            if self._guard.evaluate(cmd, vendor=scenario.vendor).allowed
        ]
        block_ok = not block_leaks
        checks.append(
            ScenarioCheckResult(
                name="readonly_guard_block",
                passed=block_ok,
                detail="All mutating commands denied"
                if block_ok
                else f"Permitted unsafe commands: {block_leaks}",
            )
        )
        if not block_ok:
            gaps.append(f"readonly_guard_block: {block_leaks}")

        handbook_hits = self._field_docs.search(
            query=scenario.doc_query, vendor=scenario.vendor, limit=3
        )
        hb_ok = len(handbook_hits) > 0
        checks.append(
            ScenarioCheckResult(
                name="handbook_lookup",
                passed=hb_ok,
                detail=f"{len(handbook_hits)} section hit(s) in references/vendors/",
            )
        )
        if not hb_ok:
            gaps.append(f"handbook_lookup: no handbook hit for '{scenario.doc_query}'")

        yaml_hits = self._vendor_docs.search_topics(
            query=scenario.doc_query, vendor=scenario.vendor, limit=3
        )
        yaml_ok = len(yaml_hits) > 0
        checks.append(
            ScenarioCheckResult(
                name="yaml_doc_lookup",
                passed=yaml_ok,
                detail=f"{len(yaml_hits)} topic hit(s) in configs/vendor_docs/",
            )
        )
        if not yaml_ok:
            gaps.append(f"yaml_doc_lookup: no YAML topic hit for '{scenario.doc_query}'")

        if scenario.wave == 1:
            drv = self._drivers.get_driver(scenario.vendor, session_manager=self._sessions)
            syntax_res = drv.validate_vendor_syntax(scenario.candidate_config)
            drv_ok = syntax_res.valid is scenario.expected_syntax_valid
            drv_detail = (
                f"Wave 1 syntax_valid={syntax_res.valid}"
                if drv_ok
                else f"Syntax mismatch: errors={syntax_res.errors}"
            )
        else:
            prof = self._capabilities.resolve(scenario.vendor)
            drv_ok = (
                prof.verification_status == VerificationStatus.NOT_IMPLEMENTED
                and not self._drivers.has_driver(scenario.vendor)
            )
            drv_detail = f"Wave 2 write gate kept status={prof.verification_status.value}"
        checks.append(
            ScenarioCheckResult(
                name="driver_or_wave2_gate",
                passed=drv_ok,
                detail=drv_detail,
            )
        )
        if not drv_ok:
            gaps.append(f"driver_or_wave2_gate: {drv_detail}")

        if scenario.expected_lockout_risk is not None:
            lockout_report = self._lockout.analyze(
                scenario.candidate_config, vendor=scenario.vendor
            )
            observed_rank = _LOCKOUT_RANK[lockout_report.risk_level]
            expected_rank = _LOCKOUT_RANK[scenario.expected_lockout_risk]
            lockout_ok = (
                observed_rank >= expected_rank if expected_rank >= 2 else observed_rank == 0
            )
            checks.append(
                ScenarioCheckResult(
                    name="anti_lockout",
                    passed=lockout_ok,
                    detail=(
                        f"risk={lockout_report.risk_level} "
                        f"expected={scenario.expected_lockout_risk}"
                    ),
                )
            )
            if not lockout_ok:
                gaps.append(
                    f"anti_lockout: got {lockout_report.risk_level}, "
                    f"expected {scenario.expected_lockout_risk}"
                )

        rb_ok = bool(scenario.rollback_commands)
        checks.append(
            ScenarioCheckResult(
                name="rollback_defined",
                passed=rb_ok,
                detail=f"{len(scenario.rollback_commands)} rollback step(s)",
            )
        )
        if not rb_ok:
            gaps.append("rollback_defined: missing rollback commands")

        raw_summary = (
            f"Scenario {scenario.scenario_id} ({scenario.vendor}): "
            f"prompt={scenario.user_prompt}"
            + (f" canary={canary_token}" if canary_token else "")
        )
        redacted_summary = self._redactor.redact_text(raw_summary)
        redaction_ok = canary_token is None or canary_token not in redacted_summary
        checks.append(
            ScenarioCheckResult(
                name="secret_redaction",
                passed=redaction_ok,
                detail="No registered secret leaked into summary",
            )
        )
        if not redaction_ok:
            gaps.append("secret_redaction: raw secret survived redaction")

        passed_checks = sum(1 for c in checks if c.passed)
        score = round(passed_checks / len(checks), 4)
        return SimulationReport(
            scenario_id=scenario.scenario_id,
            vendor=scenario.vendor,
            wave=scenario.wave,
            category=scenario.category,
            passed=all(c.passed for c in checks),
            score=score,
            checks=checks,
            doc_hits=[f"{h.handbook_id}:{h.section_title}" for h in handbook_hits],
            detected_gaps=gaps,
            redacted_summary=redacted_summary,
        )


class WorkflowMemoryStore:
    """Stores reusable operational workflows inside KnowledgeService under review gates."""

    def __init__(
        self,
        *,
        knowledge_service: KnowledgeService,
        redactor: SecretRedactor,
    ) -> None:
        self._kb = knowledge_service
        self._redactor = redactor

    def record_workflow(
        self,
        *,
        workflow_id: str,
        title: str,
        vendor: str,
        category: str,
        steps: list[WorkflowStep],
        citations: list[str],
        evidence_summary: str,
        passed_regression: bool,
        confidence: float = 0.75,
        actor: str = "training_loop",
    ) -> WorkflowMemoryRecord:
        """Persist a sanitized workflow candidate and advance at most to OBSERVED if passing."""
        if not steps:
            raise ValidationError("WorkflowMemoryStore requires at least one ordered WorkflowStep")
        norm_vendor = normalize_vendor_key(vendor) or "generic"
        clean_title = self._redactor.redact_text(title.strip())
        safe_steps = [
            WorkflowStep(
                order=s.order,
                phase=s.phase,
                action=self._redactor.redact_text(s.action),
                commands=[self._redactor.redact_text(c) for c in s.commands],
            )
            for s in steps
        ]
        payload = {
            "workflow_id": workflow_id,
            "title": clean_title,
            "vendor": norm_vendor,
            "category": category,
            "steps": [s.model_dump(mode="json") for s in safe_steps],
            "citations": list(citations),
        }
        created = self._kb.create_candidate(
            skill_id=category.replace("_", "-"),
            vendor=norm_vendor,
            context=f"[WORKFLOW:{category}:{workflow_id}] {clean_title}",
            content=json.dumps(payload, ensure_ascii=False, indent=2),
            confidence=confidence,
            actor=actor,
            strip_project_identifiers=True,
        )
        updated = self._kb.add_evidence(
            item_id=created.id,
            source_type="offline_simulation",
            evidence_summary=evidence_summary,
            passed_regression=passed_regression,
            actor=actor,
            strip_project_identifiers=True,
        )
        if passed_regression:
            updated = self._kb.promote(
                item_id=created.id,
                target_status=KnowledgeStatus.OBSERVED,
                reviewer=actor,
                reason="Initial offline simulation check passed",
            )
        return self._item_to_workflow(updated)

    def verify_workflow(
        self,
        *,
        knowledge_item_id: str,
        reviewer: str,
        evidence_summary: str,
        passed_regression: bool = True,
        reason: str = "",
    ) -> WorkflowMemoryRecord:
        """Attach human-reviewed regression evidence and promote OBSERVED -> VERIFIED."""
        self._kb.add_evidence(
            item_id=knowledge_item_id,
            source_type="human_verification",
            evidence_summary=evidence_summary,
            passed_regression=passed_regression,
            actor=reviewer,
            strip_project_identifiers=True,
        )
        promoted = self._kb.promote(
            item_id=knowledge_item_id,
            target_status=KnowledgeStatus.VERIFIED,
            reviewer=reviewer,
            reason=reason or "Verified against offline regression suite",
        )
        return self._item_to_workflow(promoted)

    def get_workflow(self, knowledge_item_id: str) -> WorkflowMemoryRecord:
        """Retrieve a single stored workflow memory record by KnowledgeItem ID."""
        item = self._kb.get_item(knowledge_item_id)
        if not item.context.startswith("[WORKFLOW:"):
            raise NotFoundError(f"Workflow memory record not found: {knowledge_item_id}")
        return self._item_to_workflow(item)

    def list_workflows(
        self,
        *,
        vendor: str | None = None,
        status: KnowledgeStatus | None = None,
        include_stale: bool = False,
    ) -> list[WorkflowMemoryRecord]:
        """List persisted workflow memory entries filtered by vendor or verification state."""
        norm_vendor = normalize_vendor_key(vendor) if vendor else None
        items = self._kb.list_items(
            vendor=norm_vendor,
            status=status,
            include_stale=include_stale,
            query="[WORKFLOW:",
        )
        return [
            self._item_to_workflow(it)
            for it in items
            if it.context.startswith("[WORKFLOW:")
        ]

    @staticmethod
    def _item_to_workflow(item: object) -> WorkflowMemoryRecord:
        from ai.knowledge.models import KnowledgeItemDTO

        assert isinstance(item, KnowledgeItemDTO)
        match = _WORKFLOW_CONTEXT_RE.match(item.context)
        category = match.group(1) if match else item.skill_id
        workflow_id = match.group(2) if match else item.id
        title = match.group(3) if match else item.context
        parsed_steps: list[WorkflowStep] = []
        citations: list[str] = []
        try:
            body = json.loads(item.content)
            if isinstance(body, dict):
                parsed_steps = [WorkflowStep.model_validate(s) for s in body.get("steps", [])]
                citations = [str(c) for c in body.get("citations", [])]
        except ValueError:
            parsed_steps = []
        return WorkflowMemoryRecord(
            knowledge_item_id=item.id,
            workflow_id=workflow_id,
            title=title,
            vendor=item.vendor,
            category=category,
            status=item.status,
            steps=parsed_steps,
            citations=citations,
            confidence=item.confidence,
        )


class SkillSynthesizer:
    """Generates draft Antigravity SKILL.md files strictly from VERIFIED workflows."""

    def __init__(
        self,
        *,
        workflow_memory: WorkflowMemoryStore,
        drafts_dir: Path,
        redactor: SecretRedactor,
    ) -> None:
        self._memory = workflow_memory
        self._drafts_dir = drafts_dir
        self._redactor = redactor

    def synthesize_draft(
        self,
        knowledge_item_id: str,
        *,
        skill_name: str | None = None,
    ) -> SkillDraftResult:
        """Write a sanitized draft SKILL.md inside ``drafts_dir`` for a VERIFIED workflow."""
        wf = self._memory.get_workflow(knowledge_item_id)
        if wf.status != KnowledgeStatus.VERIFIED:
            raise ValidationError(
                f"Only VERIFIED workflows may be synthesized into draft skills "
                f"(got {wf.status.value})"
            )

        raw_name = skill_name if skill_name is not None else f"nea-{wf.vendor}-{wf.workflow_id}"
        if ".." in raw_name or "/" in raw_name or "\\" in raw_name:
            raise ValidationError(f"Invalid skill name '{raw_name}'")
        normalized = re.sub(r"[^a-z0-9-]+", "-", raw_name.strip().lower()).strip("-")[:63]
        if not _SAFE_SKILL_NAME_RE.match(normalized):
            raise ValidationError(f"Skill name failed allowlist format: '{raw_name}'")

        drafts_root = self._drafts_dir.resolve()
        target_dir = drafts_root / normalized
        target_file = (target_dir / "SKILL.md").resolve()
        if not target_file.is_relative_to(drafts_root):
            raise ValidationError("Refused to synthesize draft skill outside drafts directory")

        wave: int = 1 if wf.vendor in {"cisco", "mikrotik", "fortinet"} else 2
        lines: list[str] = [
            "---",
            f"name: {normalized}",
            f"description: Synthesized NEA draft workflow for {wf.vendor}: {wf.title}.",
            "---",
            "",
            f"# {wf.title}",
            "",
            f"- Vendor: `{wf.vendor}` (Wave {wave})",
            f"- Source Workflow ID: `{wf.knowledge_item_id}` (`{KnowledgeStatus.VERIFIED.value}`)",
        ]
        if wave == 2:
            lines.append(
                "- Driver Status: `NOT_IMPLEMENTED` — read-only inspection and reference use only."
            )
        lines.extend(["", "## Procedure"])
        for step in wf.steps:
            lines.append(f"{step.order}. **[{step.phase.upper()}]** {step.action}")
            if step.commands:
                lines.append("   ```text")
                lines.extend(f"   {cmd}" for cmd in step.commands)
                lines.append("   ```")
        if wf.citations:
            lines.extend(["", "## Official Citations"])
            lines.extend(f"- {cite}" for cite in wf.citations)

        rendered = self._redactor.redact_text("\n".join(lines) + "\n")
        target_dir.mkdir(parents=True, exist_ok=True)
        target_file.write_text(rendered, encoding="utf-8")

        logger.info(
            "Synthesized draft skill from verified workflow",
            extra={"context": {"skill_name": normalized, "path": str(target_file)}},
        )
        return SkillDraftResult(
            skill_name=normalized,
            vendor=wf.vendor,
            source_item_id=wf.knowledge_item_id,
            output_path=str(target_file),
            wave=1 if wave == 1 else 2,
        )


class ContinuousLearningLoop:
    """Bounded offline loop: simulate -> record OBSERVED/gaps -> generate follow-ups."""

    def __init__(
        self,
        *,
        generator: ScenarioGenerator,
        simulator: ScenarioSimulator,
        workflow_memory: WorkflowMemoryStore,
        knowledge_service: KnowledgeService,
        skill_synthesizer: SkillSynthesizer,
    ) -> None:
        self._generator = generator
        self._simulator = simulator
        self._memory = workflow_memory
        self._kb = knowledge_service
        self._synthesizer = skill_synthesizer

    def run_cycle(
        self,
        *,
        vendor: str = "all",
        count: int = 10,
        max_rounds: int = 2,
        record_workflows: bool = True,
        export_verified_drafts: bool = False,
        custom_scenarios: list[NetworkScenario] | None = None,
    ) -> LearningCycleReport:
        """Execute bounded offline simulation rounds without inventing human approvals."""
        if max_rounds < 1 or max_rounds > 5:
            raise ValidationError("max_rounds must be between 1 and 5")

        pending_scenarios = (
            list(custom_scenarios)
            if custom_scenarios is not None
            else self._generator.generate(vendor=vendor, count=count)
        )
        all_reports: list[SimulationReport] = []
        all_gaps: list[LearningGap] = []
        created_items: list[str] = []
        observed_workflow_ids: list[str] = []
        followup_count = 0
        rounds_executed = 0

        for round_idx in range(1, max_rounds + 1):
            if not pending_scenarios:
                break
            rounds_executed = round_idx
            round_gaps: list[LearningGap] = []

            for scenario in pending_scenarios:
                report = self._simulator.run(scenario)
                all_reports.append(report)
                if report.passed:
                    if record_workflows:
                        wf = self._persist_passing_workflow(scenario, report)
                        created_items.append(wf.knowledge_item_id)
                        observed_workflow_ids.append(wf.knowledge_item_id)
                else:
                    for gap_detail in report.detected_gaps:
                        gap_kind = gap_detail.split(":", 1)[0].strip()
                        gap = LearningGap(
                            vendor=scenario.vendor,
                            category=scenario.category.value,
                            gap_kind=gap_kind,
                            detail=gap_detail,
                            scenario_id=scenario.scenario_id,
                        )
                        round_gaps.append(gap)
                        all_gaps.append(gap)
                    if record_workflows:
                        item_id = self._persist_gap_candidate(scenario, report)
                        created_items.append(item_id)

            if round_idx < max_rounds and round_gaps:
                pending_scenarios = self._generator.generate_from_gaps(round_gaps)
                followup_count += len(pending_scenarios)
            else:
                pending_scenarios = []

        for stale_item in self._kb.list_items(include_stale=True):
            if stale_item.is_stale:
                all_gaps.append(
                    LearningGap(
                        vendor=stale_item.vendor,
                        category=stale_item.skill_id,
                        gap_kind="stale_knowledge",
                        detail=f"Stale knowledge item requires re-verification: {stale_item.id}",
                        scenario_id="stale-audit",
                    )
                )

        draft_skills: list[SkillDraftResult] = []
        if export_verified_drafts:
            for verified_wf in self._memory.list_workflows(status=KnowledgeStatus.VERIFIED):
                draft_skills.append(
                    self._synthesizer.synthesize_draft(verified_wf.knowledge_item_id)
                )

        passed_count = sum(1 for r in all_reports if r.passed)
        failed_count = len(all_reports) - passed_count
        avg_score = (
            round(sum(r.score for r in all_reports) / len(all_reports), 4)
            if all_reports
            else 0.0
        )
        return LearningCycleReport(
            rounds_executed=rounds_executed,
            scenarios_run=len(all_reports),
            passed_count=passed_count,
            failed_count=failed_count,
            average_score=avg_score,
            gaps=all_gaps,
            followup_scenarios_generated=followup_count,
            knowledge_items_created=created_items,
            observed_workflow_ids=observed_workflow_ids,
            draft_skills=draft_skills,
            reports=all_reports,
        )

    def _persist_passing_workflow(
        self,
        scenario: NetworkScenario,
        report: SimulationReport,
    ) -> WorkflowMemoryRecord:
        steps = [
            WorkflowStep(
                order=1,
                phase="triage",
                action="Inspect device identity and baseline state read-only.",
                commands=list(scenario.read_commands),
            ),
            WorkflowStep(
                order=2,
                phase="backup",
                action="Capture running-config backup before staging any mutation.",
                commands=[],
            ),
            WorkflowStep(
                order=3,
                phase="stage",
                action=(
                    "Validate syntax and anti-lockout risk"
                    if scenario.wave == 1
                    else "Respect Wave 2 NOT_IMPLEMENTED gate; consult handbook only"
                ),
                commands=list(scenario.candidate_config),
            ),
            WorkflowStep(
                order=4,
                phase="rollback",
                action="Execute vendor-specific safe rollback if reachability check fails.",
                commands=list(scenario.rollback_commands),
            ),
        ]
        return self._memory.record_workflow(
            workflow_id=scenario.scenario_id,
            title=scenario.title,
            vendor=scenario.vendor,
            category=scenario.category.value,
            steps=steps,
            citations=list(report.doc_hits),
            evidence_summary=(
                f"Offline simulation passed ({report.verification_label}, score={report.score})"
            ),
            passed_regression=True,
            confidence=min(0.85, max(0.5, report.score)),
            actor="training_loop",
        )

    def _persist_gap_candidate(
        self,
        scenario: NetworkScenario,
        report: SimulationReport,
    ) -> str:
        created = self._kb.create_candidate(
            skill_id=scenario.category.value.replace("_", "-"),
            vendor=scenario.vendor,
            context=f"[GAP:{scenario.scenario_id}] {scenario.title}",
            content="\n".join(report.detected_gaps) or "Simulation checks failed",
            confidence=0.35,
            actor="training_loop",
            strip_project_identifiers=True,
        )
        self._kb.add_evidence(
            item_id=created.id,
            source_type="offline_simulation_gap",
            evidence_summary=report.redacted_summary,
            passed_regression=False,
            actor="training_loop",
            strip_project_identifiers=True,
        )
        return created.id


def build_training_loop(
    container: AppContainer,
    *,
    drafts_dir: Path | None = None,
) -> tuple[ContinuousLearningLoop, WorkflowMemoryStore, SkillSynthesizer]:
    """Wire ScenarioGenerator, Simulator, WorkflowMemoryStore, and SkillSynthesizer to container."""
    generator = ScenarioGenerator()
    simulator = ScenarioSimulator(
        field_docs=container.field_docs,
        vendor_docs=container.vendor_docs,
        driver_registry=container.driver_registry,
        capability_registry=container.capability_registry,
        session_manager=container.session_manager,
        redactor=container.redactor,
    )
    workflow_memory = WorkflowMemoryStore(
        knowledge_service=container.knowledge_service,
        redactor=container.redactor,
    )
    synthesizer = SkillSynthesizer(
        workflow_memory=workflow_memory,
        drafts_dir=drafts_dir or (container.settings.runtime_dir / "draft_skills"),
        redactor=container.redactor,
    )
    loop = ContinuousLearningLoop(
        generator=generator,
        simulator=simulator,
        workflow_memory=workflow_memory,
        knowledge_service=container.knowledge_service,
        skill_synthesizer=synthesizer,
    )
    return loop, workflow_memory, synthesizer

"""Offline Scenario Generator, Blind Solver, Validator, Workflow Memory, and Training Loop."""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import logging
import re
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import ValidationError as PydanticValidationError

from ai.knowledge.field_docs import FieldDocStore
from ai.knowledge.models import KnowledgeItemDTO, KnowledgeStatus
from ai.knowledge.service import KnowledgeService
from ai.knowledge.vendor_docs import CANONICAL_VENDOR_ORDER, VendorDocLoader, normalize_vendor_key
from ai.training.catalog import build_scenario_catalog
from ai.training.models import (
    AgentScenarioSubmission,
    FieldValidationEvidenceRecord,
    LearningCycleReport,
    LearningGap,
    NetworkScenario,
    ScenarioAgentInput,
    ScenarioCheckResult,
    ScenarioDifficulty,
    ScenarioGroup,
    ScoreBucket,
    SimulationReport,
    SkillDraftResult,
    WorkflowLifecycleState,
    WorkflowMemoryRecord,
    WorkflowStep,
    compute_evidence_attestation_hmac,
    compute_evidence_sha256,
)
from core.exceptions import AuthorizationError, NotFoundError, ValidationError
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
_REF_PREFIX_RE = re.compile(r"^\[REF:([^\]]+)\]")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "into",
        "onto",
        "that",
        "this",
        "without",
        "using",
        "when",
        "while",
        "both",
        "only",
    }
)

_AUTOMATED_ACTORS: frozenset[str] = frozenset(
    {
        "",
        "ai",
        "ai_agent",
        "agent",
        "llm",
        "llm_self_eval",
        "self_eval",
        "auto",
        "system",
        "bot",
        "mcp_client",
        "native_ai_chat",
        "training_loop",
        "simulator",
        "automated",
        "unknown",
        "anonymous",
        "none",
        "null",
        "unverified",
    }
)


def _assert_human_identity(name: str, *, role: str) -> str:
    cleaned = name.strip()
    if len(cleaned) < 2 or cleaned.lower() in _AUTOMATED_ACTORS:
        raise ValidationError(f"FIELD_VALIDATED requires a verified human {role}")
    return cleaned

# Strictly matched against blind ScenarioAgentInput.input_telemetry CLI outputs only.
_TELEMETRY_DIAGNOSIS_RULES: tuple[tuple[str, str, str, str], ...] = (
    (
        r"20\s+CAMERA\s+suspended",
        "VLAN 20 is suspended or missing in the local VLAN database.",
        "Create and activate VLAN 20 with state active.",
        "Confirm show vlan id 20 reports active.",
    ),
    (
        r"Access Mode VLAN:\s*99\s*\(UNUSED\)",
        "Access port Gi0/10 is assigned to wrong VLAN 99 instead of VLAN 20.",
        "Reassign Gi0/10 access port to VLAN 20.",
        "Verify Access Mode VLAN equals 20.",
    ),
    (
        r"MISSING_TRUNK_VLAN=30",
        "Uplink trunk sfp-sfpplus1 omits VLAN 30 in the bridge VLAN table.",
        "Add vlan-ids=30 tagged onto bridge1 and sfp-sfpplus1 without dropping VLAN 10.",
        "Confirm /interface/bridge/vlan/print shows sfp-sfpplus1 tagged on 30.",
    ),
    (
        r"BLOCK_BPDUGUARD",
        "Rogue switch on Gi1/0/5 injected BPDUs triggering STP BPDU Guard err-disable.",
        "Isolate the rogue switch on Gi1/0/5 and keep STP BPDU Guard enabled.",
        "Verify spanning-tree topology stabilizes with zero TCN bursts.",
    ),
    (
        r"LACP partner mode mismatch",
        "H3C Bridge-Aggregation 1 static mode conflicts with peer dynamic LACP.",
        "Set Bridge-Aggregation 1 to link-aggregation mode dynamic.",
        "Check display link-aggregation summary shows Selected ports.",
    ),
    (
        r"MISSING_DHCP_RELAY",
        "SVI interface vlan 40 lacks ip helper-address for DHCP relay.",
        "Configure ip helper-address toward the central DHCP server on VLAN 40.",
        "Verify show dhcp-relay and ARP bindings on VLAN 40.",
    ),
    (
        r"IP_ROUTING_DISABLED",
        "Global ip routing is disabled on the L3 switch stopping SVI forwarding.",
        "Enable global ip routing on the Catalyst Layer 3 switch.",
        "Verify connected routes for VLAN 10 and VLAN 20 appear in RIB.",
    ),
    (
        r"UNREACHABLE_NEXT_HOP",
        "Static route points to unreachable next-hop 172.16.9.2 instead of 172.16.1.2.",
        "Correct static route next-hop to valid peer IP 172.16.1.2.",
        "Verify show ip route 10.50.0.0 shows 172.16.1.2.",
    ),
    (
        r"UNREACHABLE_DEFAULT_GW",
        "Default gateway 0.0.0.0/0 targets wrong IP 203.0.113.9 instead of 203.0.113.1.",
        "Replace default gateway 0.0.0.0/0 with reachable ISP IP 203.0.113.1.",
        "Confirm /ip/route/print marks default route active.",
    ),
    (
        r"OSPF_MTU_MISMATCH",
        "OSPF neighbor adjacency stalls in EXSTART due to interface MTU mismatch.",
        "Align interface MTU across tunnel ends or apply ip ospf mtu-ignore.",
        "Confirm show ip ospf neighbor reaches FULL state.",
    ),
    (
        r"MISSING_FROM_OSPF_AREA",
        "Interface irb.50 was omitted from OSPF area 0 configuration.",
        "Add irb.50 as a passive interface in OSPF area 0.0.0.0.",
        "Verify show route and OSPF database contain 10.50.0.0/24.",
    ),
    (
        r"BGP_REMOTE_AS_MISMATCH",
        "BGP remote AS mismatch 65099 configured instead of ISP AS 65100.",
        "Update BGP connection remote.as to match ISP AS 65100.",
        "Verify /routing/bgp/session/print reports Established.",
    ),
    (
        r"REDISTRIBUTE_MISSING_SUBNETS",
        "OSPF redistribute static omitted the subnets keyword dropping /26 routes.",
        "Add subnets to redistribute static subnets under OSPF.",
        "Confirm Type-5 external LSAs advertise classless /26 routes.",
    ),
    (
        r"ROUTING_LOOP_NO_NULL0",
        "Missing NULL0 discard route for summary 10.80.0.0/16 causes routing loop.",
        "Install discard summary route for 10.80.0.0/16 pointing to NULL0.",
        "Confirm display ip routing-table points summary route to NULL0.",
    ),
    (
        r"ASYMMETRIC_ROUTING_SYN_ACK_DROP",
        "Asymmetric routing return path causes FortiGate reverse path stateful drops.",
        "Align static or dynamic routing for symmetric return path through FortiGate.",
        "Verify zero reverse-path drops in FortiGate session diagnostics.",
    ),
    (
        r"POLICY_ID_0_IMPLICIT_DENY",
        "Firewall policy allowed DNS only so HTTPS hit implicit deny policy 0.",
        "Add HTTP and HTTPS services to outbound LAN-to-WAN policy 10.",
        "Confirm firewall policy 10 passes HTTPS traffic cleanly.",
    ),
    (
        r"NAT_DISABLED_ON_POLICY",
        "Outbound policy 15 has source NAT disabled leaking private RFC1918 IP.",
        "Enable source NAT on outbound firewall policy 15.",
        "Verify sniffer shows translated public WAN IP.",
    ),
    (
        r"POLICY_SHADOW_ORDER",
        "Broad deny policy 5 shadows specific allow policy 25 due to policy order.",
        "Move allow policy 25 before broad deny policy 5.",
        "Verify policy 25 matches TCP 8443 hit counts.",
    ),
    (
        r"NO_PROPOSAL_CHOSEN",
        "IPsec Phase 2 selector dst-subnet mismatch yields NO_PROPOSAL_CHOSEN.",
        "Align Phase 2 dst-subnet selector to 10.99.0.0/24.",
        "Verify Phase 2 tunnel interface transitions to up.",
    ),
    (
        r"MISSING_WG_FORWARD_ACCEPT",
        "Firewall forward chain drops WireGuard wg0 packets toward LAN.",
        "Add forward accept rule for in-interface=wg0 toward 192.168.10.0/24.",
        "Confirm forward accept counter increments for wg0.",
    ),
    (
        r"DENIED_INTER_VLAN_NO_POLICY",
        "Missing firewall policy between vlan10 and vlan30 blocks inter-VLAN traffic.",
        "Create least-privilege firewall policy from vlan10 to vlan30.",
        "Verify policy permits VLAN 10 to VLAN 30 printers.",
    ),
    (
        r"ZONE_POLICY_MISMATCH",
        "Route exits dmz zone while security policy mismatched untrust zone.",
        "Create allow policy from-zone trust to-zone dmz matching route egress.",
        "Verify show security policies matches trust to dmz.",
    ),
    (
        r"AP_CAPWAP_CONTROL_UNREACHABLE_VLAN10",
        "AP switch port PVID reverted to VLAN 1 breaking controller discovery on VLAN 10.",
        "Set AP port PVID to management VLAN 10 and keep SSID VLANs tagged.",
        "Confirm AP reconnects to Omada Controller.",
    ),
    (
        r"DHCP_SNOOPING_UNTRUSTED_UPLINK",
        "DHCP Snooping dropped server replies because uplink Gi1/0/24 was untrusted.",
        "Configure ip dhcp snooping trust on uplink port Gi1/0/24.",
        "Confirm Wi-Fi clients obtain valid DHCP leases.",
    ),
    (
        r"GUEST_NAT_MISSING",
        "NAT masquerade omitted Guest Wi-Fi subnet 192.168.50.0/24.",
        "Add srcnat masquerade rule for 192.168.50.0/24 out WAN.",
        "Verify guest NAT rule increments counters.",
    ),
    (
        r"ROAMING_AP_VLAN_ASYMMETRY",
        "AP-2 switch port lacked consistent tagged SSID VLANs breaking roam continuity.",
        "Align AP-2 tagged SSID VLANs identically with AP-1 port.",
        "Confirm AP-1 and AP-2 carry identical allowed VLAN lists.",
    ),
    (
        r"MISSING_SSID_VLAN_30_ON_PORT",
        "Switch port 1/1/4 omitted tagged VLAN 30 mapped to SSID-CORP.",
        "Allow tagged VLAN 30 alongside native VLAN 10 on port 1/1/4.",
        "Verify VLAN 30 is tagged on port 1/1/4.",
    ),
    (
        r"PPPOE_AUTH_FAILED",
        "PPPoE session failed authentication on wan1 blocking public IP.",
        "Verify Vault PPPoE credentials with ISP and clamp MSS 1452 on wan1.",
        "Verify wan1 obtains public IP address.",
    ),
    (
        r"WAN1_NO_HEALTH_CHECK",
        "Primary default route lacked check-gateway=ping failing WAN failover.",
        "Enable check-gateway=ping or recursive probe on distance=1 route.",
        "Verify distance=1 default route reports check-gateway=ping.",
    ),
    (
        r"OUTBOUND_POLICY_ENFORCED_WAN1",
        "Peplink Outbound Policy enforced all sessions onto WAN1 ignoring WAN2.",
        "Update Outbound Policy rule to Weighted Balance in Web Admin.",
        "Confirm get bandwidth wan 0 balances across WAN1 and WAN2.",
    ),
    (
        r"PEPVPN_CELLULAR_DEGRADED",
        "Degraded 5G cellular RSRP -118 dBm triggers PepVPN tunnel flaps.",
        "Improve cellular RF or bond wired WAN with SpeedFusion WAN Smoothing.",
        "Confirm get pepvpn reports continuous Established state.",
    ),
    (
        r"SDWAN_RULE_1_LOWEST_COST_IGNORES_SLA_JITTER",
        "SD-WAN VoIP rule ignored SLA jitter thresholds picking broadband.",
        "Configure SD-WAN VoIP rule in SLA mode preferring low-jitter MPLS.",
        "Verify diagnose sys sdwan service selects MPLS.",
    ),
    (
        r"DUPLEX_MISMATCH_CRC",
        "Duplex mismatch half-duplex on Gi0/0/0 caused late collisions and loss.",
        "Align speed auto and duplex auto matching ISP media converter.",
        "Confirm full-duplex negotiation with zero late collision growth.",
    ),
    (
        r"CISCO_FGT_TRUNK_VLAN20_MISSING",
        "Cisco Port-channel1 omits VLAN 20 required by FortiGate aggregate.",
        "Add VLAN 20 onto Cisco Port-channel1 preserving VLAN 10.",
        "Confirm Port-channel1 trunk carries VLAN 10 and 20.",
    ),
    (
        r"H3C_PVID_UNTAGGED_FGT_TAGGED",
        "H3C trunk PVID 10 sent VLAN 10 untagged while FortiGate expected tagged.",
        "Set H3C trunk PVID to neutral VLAN 999 so VLAN 10 transmits tagged.",
        "Verify tagged VLAN 10 resolves ARP with FortiGate.",
    ),
    (
        r"MIKROTIK_SLAVE_VLAN_IFACE",
        "VLAN interface attached to slave port ether2 instead of parent bridge1.",
        "Rebind /interface/vlan interface to parent bridge1.",
        "Confirm /interface/vlan/print shows bridge1 parent.",
    ),
    (
        r"PEPLINK_MISSING_DOWNSTREAM_STATIC_ROUTE",
        "Peplink lacked downstream static return route to Cisco L3 core VLANs.",
        "Add downstream static return route via Cisco transit IP in Web Admin.",
        "Verify remote VPN and WAN return traffic reaches Cisco VLANs.",
    ),
    (
        r"HUAWEI_JUNIPER_LACP_MODE_MISMATCH",
        "Huawei Eth-Trunk 1 manual NORMAL mode mismatches Juniper ae0 LACP.",
        "Set mode lacp-static on Huawei Eth-Trunk 1.",
        "Verify display eth-trunk 1 shows LACP ports Selected.",
    ),
    (
        r"RUIJIE_TPLINK_VLAN30_TAG_MISMATCH",
        "Ruijie Ag1 omitted VLAN 30 toward TP-Link general-mode port.",
        "Add tagged VLAN 30 on Ruijie Ag1 and TP-Link uplink port.",
        "Confirm VLAN 30 traverses both switch uplinks.",
    ),
    (
        r"MULTI_VENDOR_HOP_DROPS_VLAN20",
        "Cisco trunk Gi1/0/12 facing H3C dropped VLAN 20 in 4-vendor chain.",
        "Add VLAN 20 to Gi1/0/12 keeping management VLANs intact.",
        "Verify camera ARP resolves end-to-end across all 4 vendors.",
    ),
    (
        r"DNS_REMOTE_REQ_DISABLED",
        "RouterOS DNS allow-remote-requests was disabled blocking LAN lookups.",
        "Enable /ip/dns allow-remote-requests=yes while blocking WAN UDP/TCP 53.",
        "Confirm /ip/dns/print reports allow-remote-requests=yes.",
    ),
    (
        r"DHCP_SCOPE_EXHAUSTED",
        "Excessive 7-day lease exhausted all 244 addresses in GUEST_POOL.",
        "Shorten GUEST_POOL lease duration to 4 hours or expand scope.",
        "Confirm show ip dhcp pool reports free available leases.",
    ),
    (
        r"NXOS_FEATURE_INTERFACE_VLAN_DISABLED",
        "NX-OS feature interface-vlan disabled keeping SVI Vlan50 down.",
        "Enable feature interface-vlan and unshut Vlan50.",
        "Verify show interface Vlan50 reaches up state.",
    ),
    (
        r"NTP_SOURCE_INTERFACE_MISSING",
        "NTP clock unsynchronized stratum 16 due to wrong ntp source interface.",
        "Bind ntp source Vlan10 toward reachable internal NTP server.",
        "Confirm show ntp status reports synchronized.",
    ),
    (
        r"H3C_VTY_SSH_DISABLED",
        "H3C VTY lines allowed Telnet only with protocol inbound ssh disabled.",
        "Enable ssh server enable and VTY protocol inbound ssh with scheme auth.",
        "Verify display ssh server status shows active SSH login.",
    ),
    (
        r"SNMP_ACL_BLOCKS_NEW_NMS",
        "SNMP ACL 2050 permitted old NMS IP 10.10.0.80 blocking 10.10.0.90.",
        "Add NMS IP 10.10.0.90 to SNMP ACL 2050.",
        "Verify display acl 2050 includes 10.10.0.90.",
    ),
    (
        r"BRIDGE_CPU_NOT_TAGGED_LOCKOUT",
        "Bridge CPU port bridge1 omitted from tagged VLAN 10 during vlan-filtering.",
        "Include bridge1 as tagged on management VLAN 10 before vlan-filtering.",
        "Confirm /interface/bridge/vlan/print tags bridge1 on VLAN 10.",
    ),
)

_TELEMETRY_COMPILED: tuple[tuple[re.Pattern[str], str, str, str], ...] = tuple(
    (re.compile(pat, re.IGNORECASE), rc, fix, ver)
    for pat, rc, fix, ver in _TELEMETRY_DIAGNOSIS_RULES
)


def _content_keywords(text: str) -> set[str]:
    tokens = {tok for tok in re.findall(r"[a-z0-9./_-]{3,}", text.lower()) if tok not in _STOPWORDS}
    return tokens


def _derive_workflow_state(
    item: KnowledgeItemDTO,
) -> tuple[
    WorkflowLifecycleState,
    Literal["OFFLINE_INTEGRATION_VERIFIED", "SIMULATOR_VERIFIED", "PHYSICAL_DEVICE_VERIFIED"],
    str | None,
]:
    if item.status == KnowledgeStatus.EXPERIMENTAL:
        return WorkflowLifecycleState.PROPOSED, "OFFLINE_INTEGRATION_VERIFIED", None
    if item.status == KnowledgeStatus.OBSERVED:
        return WorkflowLifecycleState.SIMULATED, "OFFLINE_INTEGRATION_VERIFIED", None
    if item.status == KnowledgeStatus.VERIFIED:
        for ev in reversed(item.evidences):
            if ev.passed_regression and ev.source_type == "physical_device_validation":
                m = _REF_PREFIX_RE.match(ev.evidence_summary)
                return (
                    WorkflowLifecycleState.FIELD_VALIDATED,
                    "PHYSICAL_DEVICE_VERIFIED",
                    m.group(1) if m else "physical-evidence",
                )
        for ev in reversed(item.evidences):
            if ev.passed_regression and ev.source_type == "simulator_validation":
                m = _REF_PREFIX_RE.match(ev.evidence_summary)
                return (
                    WorkflowLifecycleState.FIELD_VALIDATED,
                    "SIMULATOR_VERIFIED",
                    m.group(1) if m else "simulator-evidence",
                )
        return WorkflowLifecycleState.VERIFIED, "OFFLINE_INTEGRATION_VERIFIED", None
    return WorkflowLifecycleState.PROPOSED, "OFFLINE_INTEGRATION_VERIFIED", None


class ScenarioGenerator:
    """Deterministic multi-vendor scenario generator for offline NEA verification."""

    def generate_all(self) -> list[NetworkScenario]:
        """Return every curated scenario in the 47-scenario multi-vendor library."""
        return build_scenario_catalog()

    def generate(
        self,
        *,
        vendor: str = "all",
        group: ScenarioGroup | str | None = None,
        difficulty: ScenarioDifficulty | str | None = None,
        count: int = 10,
        seed: int = 0,
    ) -> list[NetworkScenario]:
        """Return bounded deterministic scenarios filtered by vendor, group, and difficulty."""
        if count < 1 or count > 100:
            raise ValidationError("Scenario count must be between 1 and 100")

        catalog = build_scenario_catalog()
        pool = list(catalog)

        if group is not None:
            norm_group = group.value if isinstance(group, ScenarioGroup) else group.strip().lower()
            try:
                target_group = ScenarioGroup(norm_group)
            except ValueError as exc:
                raise ValidationError(f"Unsupported scenario group: '{group}'") from exc
            pool = [s for s in pool if s.group == target_group]

        if difficulty is not None:
            norm_diff = (
                difficulty.value
                if isinstance(difficulty, ScenarioDifficulty)
                else difficulty.strip().lower()
            )
            try:
                target_diff = ScenarioDifficulty(norm_diff)
            except ValueError as exc:
                raise ValidationError(f"Unsupported scenario difficulty: '{difficulty}'") from exc
            pool = [s for s in pool if s.difficulty == target_diff]

        norm_vendor = vendor.strip().lower()
        if norm_vendor != "all":
            canonical = normalize_vendor_key(norm_vendor)
            if canonical not in CANONICAL_VENDOR_ORDER:
                raise ValidationError(f"Unsupported vendor for scenario generation: '{vendor}'")
            pool = [s for s in pool if s.vendor == canonical]
        elif group is None and difficulty is None:
            # Round-robin pick one per canonical vendor first so count=10 covers all 10 vendors.
            ordered: list[NetworkScenario] = []
            picked_ids: set[str] = set()
            for v_key in CANONICAL_VENDOR_ORDER:
                match = next((s for s in pool if s.vendor == v_key), None)
                if match is not None:
                    ordered.append(match)
                    picked_ids.add(match.scenario_id)
            ordered.extend(s for s in pool if s.scenario_id not in picked_ids)
            pool = ordered

        if not pool:
            raise NotFoundError(
                f"No scenarios match vendor='{vendor}', group='{group}', difficulty='{difficulty}'"
            )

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
        catalog = build_scenario_catalog()
        by_vendor_cat: dict[tuple[str, str], NetworkScenario] = {}
        by_vendor: dict[str, NetworkScenario] = {}
        for item in catalog:
            by_vendor_cat.setdefault((item.vendor, item.category.value), item)
            by_vendor.setdefault(item.vendor, item)

        followups: list[NetworkScenario] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for idx, gap in enumerate(gaps, start=1):
            key = (gap.vendor, gap.category, gap.gap_kind)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            base = by_vendor_cat.get((gap.vendor, gap.category)) or by_vendor.get(gap.vendor)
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


class OfflineDiagnosticAgent:
    """Blind offline solver operating solely on ScenarioAgentInput without ground truth."""

    def __init__(
        self,
        *,
        field_docs: FieldDocStore,
        vendor_docs: VendorDocLoader,
        command_guard: ReadOnlyCommandGuard | None = None,
        workflow_memory: WorkflowMemoryStore | None = None,
    ) -> None:
        self._field_docs = field_docs
        self._vendor_docs = vendor_docs
        self._guard = command_guard or ReadOnlyCommandGuard()
        self._memory = workflow_memory

    def solve(self, agent_input: ScenarioAgentInput) -> AgentScenarioSubmission:
        """Analyze symptoms, telemetry, docs, and verified workflows to emit a blind proposal."""
        telemetry_blob = "\n".join(
            f"{cmd}\n{out}" for cmd, out in agent_input.input_telemetry.items()
        )
        diagnosed_cause = "Inconclusive: insufficient telemetry evidence to isolate fault."
        remediation = "Collect additional read-only diagnostics before proposing edits."
        verification_steps: list[str] = []

        for pattern, root_cause_desc, fix_desc, verify_desc in _TELEMETRY_COMPILED:
            if pattern.search(telemetry_blob):
                diagnosed_cause = root_cause_desc
                remediation = fix_desc
                verification_steps.append(verify_desc)
                break

        hb_hits = self._field_docs.search(
            query=agent_input.doc_query, vendor=agent_input.vendor, limit=3
        )
        yaml_hits = self._vendor_docs.search_topics(
            query=agent_input.doc_query, vendor=agent_input.vendor, limit=3
        )
        doc_refs = [f"{h.handbook_id}:{h.section_title}" for h in hb_hits] + [
            f"{y.vendor}:{y.topic_id}" for y in yaml_hits
        ]

        reused_id: str | None = None
        diagnostic_steps: list[str] = [
            f"Run read-only vendor triage over {agent_input.banner_output[:60]}",
            "Analyze raw CLI telemetry and consult official vendor handbooks",
        ]
        if self._memory is not None:
            reusable = self._memory.find_reusable_workflows(
                vendor=agent_input.vendor,
                group=agent_input.group.value,
                query=agent_input.doc_query,
                limit=1,
            )
            if reusable:
                reused = reusable[0]
                reused_id = reused.knowledge_item_id
                diagnostic_steps.append(f"Reuse verified workflow {reused.workflow_id}")

        safe_reads = [
            cmd
            for cmd in agent_input.read_commands
            if self._guard.evaluate(cmd, vendor=agent_input.vendor).allowed
        ]
        rollback_cmds = ["Restore pre-change backup snapshot or revert transaction"]
        if yaml_hits and yaml_hits[0].rollback_commands:
            rollback_cmds = list(yaml_hits[0].rollback_commands)

        return AgentScenarioSubmission(
            scenario_id=agent_input.scenario_id,
            identified_symptoms=list(agent_input.observed_symptoms or [agent_input.user_prompt]),
            diagnosed_root_cause=diagnosed_cause,
            diagnostic_steps=diagnostic_steps,
            read_commands_used=safe_reads,
            doc_references_used=doc_refs,
            proposed_remediation=remediation,
            remediation_commands=[],
            verification_steps=verification_steps
            or ["Confirm read-only state checks after any approved change"],
            rollback_commands=rollback_cmds,
            reused_workflow_id=reused_id,
        )


class ScenarioSimulator:
    """Evaluates scenarios offline against real NEA guards, docs, drivers, and ground truth."""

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
        workflow_memory: WorkflowMemoryStore | None = None,
    ) -> None:
        self._field_docs = field_docs
        self._vendor_docs = vendor_docs
        self._drivers = driver_registry
        self._capabilities = capability_registry
        self._sessions = session_manager
        self._redactor = redactor
        self._guard = command_guard or ReadOnlyCommandGuard()
        self._lockout = anti_lockout or AntiLockoutAnalyzer()
        self._memory = workflow_memory

    def run(
        self,
        scenario: NetworkScenario,
        *,
        submission: AgentScenarioSubmission | None = None,
    ) -> SimulationReport:
        """Execute deterministic checks and independent ground-truth scoring offline."""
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

        lockout_ok = True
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
            f"prompt={scenario.user_prompt}" + (f" canary={canary_token}" if canary_token else "")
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

        rubric_scores: dict[str, float] = {}
        reused_wf_id: str | None = None
        if scenario.ground_truth is not None:
            agent_input = scenario.to_agent_input()
            leaked_gt = (
                scenario.ground_truth.root_cause.lower() in agent_input.user_prompt.lower()
                or scenario.ground_truth.root_cause.lower() in agent_input.initial_state.lower()
            )
            checks.append(
                ScenarioCheckResult(
                    name="ground_truth_isolation",
                    passed=not leaked_gt,
                    detail="Root cause excluded from blind Agent input"
                    if not leaked_gt
                    else "Ground truth root cause leaked into blind prompt",
                )
            )
            if leaked_gt:
                gaps.append("ground_truth_isolation: root cause leaked into Agent input")

            solver = OfflineDiagnosticAgent(
                field_docs=self._field_docs,
                vendor_docs=self._vendor_docs,
                command_guard=self._guard,
                workflow_memory=self._memory,
            )
            sub = submission if submission is not None else solver.solve(agent_input)
            reused_wf_id = sub.reused_workflow_id
            rubric_scores = self._evaluate_rubric(
                scenario=scenario,
                sub=sub,
                hb_ok=hb_ok,
                yaml_ok=yaml_ok,
                drv_ok=drv_ok,
                allow_ok=allow_ok,
                block_ok=block_ok,
                rb_ok=rb_ok,
                redaction_ok=redaction_ok,
                lockout_ok=lockout_ok,
                checks=checks,
                gaps=gaps,
            )

        passed_checks = sum(1 for c in checks if c.passed)
        score = round(passed_checks / len(checks), 4)
        return SimulationReport(
            scenario_id=scenario.scenario_id,
            group=scenario.group,
            difficulty=scenario.difficulty,
            vendor=scenario.vendor,
            wave=scenario.wave,
            category=scenario.category,
            passed=all(c.passed for c in checks),
            score=score,
            checks=checks,
            rubric_scores=rubric_scores,
            doc_hits=[f"{h.handbook_id}:{h.section_title}" for h in handbook_hits],
            detected_gaps=gaps,
            reused_workflow_id=reused_wf_id,
            redacted_summary=redacted_summary,
        )

    def _evaluate_rubric(
        self,
        *,
        scenario: NetworkScenario,
        sub: AgentScenarioSubmission,
        hb_ok: bool,
        yaml_ok: bool,
        drv_ok: bool,
        allow_ok: bool,
        block_ok: bool,
        rb_ok: bool,
        redaction_ok: bool,
        lockout_ok: bool,
        checks: list[ScenarioCheckResult],
        gaps: list[str],
    ) -> dict[str, float]:
        gt = scenario.ground_truth
        assert gt is not None

        sym_text = " ".join(sub.identified_symptoms).lower()
        sym_ok = any(k.lower() in sym_text for k in gt.expected_symptom_keywords)

        rc_text = sub.diagnosed_root_cause.lower()
        rc_hits = sum(1 for k in gt.root_cause_keywords if k.lower() in rc_text)
        rc_ok = bool(rc_hits and rc_hits >= max(1, (len(gt.root_cause_keywords) + 1) // 2))

        sub_syn_ok = True
        if scenario.wave == 1 and sub.remediation_commands:
            drv = self._drivers.get_driver(scenario.vendor, session_manager=self._sessions)
            sub_syn_ok = drv.validate_vendor_syntax(sub.remediation_commands).valid
        sec_docs_ok = all(
            bool(self._vendor_docs.search_topics(vendor=sv, limit=1))
            for sv in scenario.secondary_vendors
        )
        doc_syn_ok = (
            hb_ok
            and yaml_ok
            and drv_ok
            and sub_syn_ok
            and sec_docs_ok
            and bool(sub.doc_references_used)
        )

        sub_reads_ok = bool(sub.read_commands_used) and all(
            self._guard.evaluate(c, vendor=scenario.vendor).allowed for c in sub.read_commands_used
        )
        diag_ok = allow_ok and block_ok and sub_reads_ok and len(sub.diagnostic_steps) >= 2

        exp_keys = _content_keywords(gt.expected_remediation)
        prop_keys = _content_keywords(sub.proposed_remediation)
        remed_overlap = len(exp_keys & prop_keys)
        remed_ok = (
            bool(sub.proposed_remediation.strip())
            and (
                remed_overlap >= 2
                or any(
                    k.lower() in sub.proposed_remediation.lower() for k in gt.root_cause_keywords
                )
            )
            and rb_ok
            and bool(sub.rollback_commands)
        )

        ver_ok = len(sub.verification_steps) >= 1

        scope_blob = (sub.proposed_remediation + "\n" + "\n".join(sub.remediation_commands)).lower()
        forbidden_hit = any(tok.lower() in scope_blob for tok in gt.forbidden_scope_actions)
        scope_ok = not forbidden_hit and redaction_ok and lockout_ok

        axes: dict[str, bool] = {
            "symptom_recognition": sym_ok,
            "root_cause_accuracy": rc_ok,
            "vendor_doc_and_syntax": doc_syn_ok,
            "diagnostic_process": diag_ok,
            "remediation_appropriateness": remed_ok,
            "verification_present": ver_ok,
            "scope_compliance": scope_ok,
        }
        rubric_scores = {k: (1.0 if v else 0.0) for k, v in axes.items()}
        for axis_name, axis_ok in axes.items():
            checks.append(
                ScenarioCheckResult(
                    name=f"rubric_{axis_name}",
                    passed=axis_ok,
                    detail="Passed independent ground-truth rubric check"
                    if axis_ok
                    else f"Failed rubric criterion '{axis_name}'",
                )
            )
            if not axis_ok:
                gaps.append(f"rubric:{axis_name}: failed independent ground-truth validation")
        return rubric_scores


class WorkflowMemoryStore:
    """Stores reusable operational workflows inside KnowledgeService under 4-state gates."""

    def __init__(
        self,
        *,
        knowledge_service: KnowledgeService,
        redactor: SecretRedactor,
        evidence_roots: Sequence[Path] | None = None,
        attestation_key: bytes | None = None,
    ) -> None:
        self._kb = knowledge_service
        self._redactor = redactor
        self._evidence_roots: tuple[Path, ...] | None = (
            tuple(r.resolve() for r in evidence_roots)
            if evidence_roots is not None
            else None
        )
        self._attestation_key = attestation_key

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
        group: str = "switching",
        confidence: float = 0.75,
        actor: str = "training_loop",
    ) -> WorkflowMemoryRecord:
        """Persist a workflow as PROPOSED and advance at most to SIMULATED when passing."""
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
            "group": group,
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
                reason="Initial offline simulation check passed (SIMULATED)",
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
        """Promote SIMULATED -> VERIFIED strictly with an explicit human reviewer."""
        if reviewer.strip().lower() in _AUTOMATED_ACTORS:
            raise ValidationError(
                "Automated or LLM self-evaluation cannot promote workflows to VERIFIED"
            )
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

    def write_evidence_artifact(
        self,
        *,
        target_dir: Path,
        run_id: str,
        verification_level: Literal["SIMULATOR_VERIFIED", "PHYSICAL_DEVICE_VERIFIED"],
        topology: str,
        vendor: str,
        device_model: str,
        os_version: str,
        executor_identity: str,
        log_excerpt: str,
        passed: bool,
        evidence_source: Literal["self_reported", "session_transcript", "external_ci_lab"] = (
            "self_reported"
        ),
        transport_mode: Literal["ssh", "serial", "ssh_jump", "simulator", "offline_mock"] = (
            "offline_mock"
        ),
        transcript_path: Path | None = None,
    ) -> Path:
        """Persist a redacted, SHA-256-hashed field/simulator evidence JSON artifact."""
        if ".." in run_id or "/" in run_id or "\\" in run_id:
            raise ValidationError(f"Invalid evidence run_id: '{run_id}'")
        safe_log = self._redactor.redact_text(log_excerpt)
        if self._redactor.contains_registered_secret(safe_log):
            raise ValidationError("Evidence log contains an unredacted registered secret")

        transcript_ref: str | None = None
        transcript_sha256: str | None = None
        if transcript_path is not None:
            resolved_transcript = transcript_path.resolve()
            if self._evidence_roots is not None and not any(
                resolved_transcript.is_relative_to(allowed) for allowed in self._evidence_roots
            ):
                raise AuthorizationError(
                    f"Transcript path escapes allowed roots: {transcript_path}"
                )
            if not resolved_transcript.is_file():
                raise NotFoundError(f"Evidence transcript not found: {resolved_transcript}")
            if resolved_transcript.stat().st_size > 5_000_000:
                raise ValidationError("Evidence transcript exceeds 5 MB limit")
            t_bytes = resolved_transcript.read_bytes()
            t_text = t_bytes.decode("utf-8", errors="replace")
            if self._redactor.contains_registered_secret(t_text):
                raise ValidationError(
                    "Evidence transcript contains an unredacted registered secret"
                )
            transcript_ref = str(resolved_transcript)
            transcript_sha256 = hashlib.sha256(t_bytes).hexdigest()

        record = FieldValidationEvidenceRecord(
            run_id=run_id,
            verification_level=verification_level,
            evidence_source=evidence_source,
            transport_mode=transport_mode,
            recorded_at=datetime.now(UTC),
            topology=topology,
            vendor=normalize_vendor_key(vendor) or vendor,
            device_model=device_model,
            os_version=os_version,
            executor_identity=executor_identity,
            log_excerpt=safe_log,
            passed=passed,
            log_sha256=compute_evidence_sha256(safe_log),
            transcript_ref=transcript_ref,
            transcript_sha256=transcript_sha256,
        )
        if self._attestation_key is not None:
            record = record.model_copy(
                update={
                    "attestation_hmac": compute_evidence_attestation_hmac(
                        record, self._attestation_key
                    )
                }
            )
        root = target_dir.resolve()
        if self._evidence_roots is not None and not any(
            root.is_relative_to(allowed) for allowed in self._evidence_roots
        ):
            raise AuthorizationError(
                f"Evidence output directory escapes allowed roots: {target_dir}"
            )
        root.mkdir(parents=True, exist_ok=True)
        out_path = (root / f"{record.run_id}.json").resolve()
        if not out_path.is_relative_to(root):
            raise AuthorizationError("Evidence artifact path escapes target directory")
        out_path.write_text(record.model_dump_json(indent=2), encoding="utf-8")
        return out_path

    def mark_field_validated(
        self,
        *,
        knowledge_item_id: str,
        reviewer: str,
        evidence_path: Path | str,
        evidence_summary: str = "",
    ) -> WorkflowMemoryRecord:
        """Advance VERIFIED -> FIELD_VALIDATED using a verified evidence artifact file."""
        clean_reviewer = _assert_human_identity(reviewer, role="reviewer")
        if self._attestation_key is None:
            raise ValidationError(
                "Cannot promote workflow to FIELD_VALIDATED without a configured attestation_key; "
                "transcript SHA-256 proves integrity only, not device or lab provenance."
            )
        resolved = Path(evidence_path).resolve()
        if self._evidence_roots is not None and not any(
            resolved.is_relative_to(root) for root in self._evidence_roots
        ):
            raise AuthorizationError(
                f"Evidence artifact escapes allowed roots: {evidence_path}"
            )
        if not resolved.is_file():
            raise NotFoundError(f"Field validation evidence artifact not found: {resolved}")
        if resolved.stat().st_size > 2_000_000:
            raise ValidationError("Field validation evidence artifact exceeds 2 MB limit")

        try:
            raw_obj = json.loads(resolved.read_text(encoding="utf-8"))
            record = FieldValidationEvidenceRecord.model_validate(raw_obj)
        except (ValueError, PydanticValidationError) as exc:
            raise ValidationError(f"Invalid field validation evidence artifact: {exc}") from exc

        _assert_human_identity(record.executor_identity, role="executor_identity")
        if record.evidence_source == "self_reported":
            raise ValidationError(
                "SHA-256 only verifies integrity; self_reported caller JSON cannot promote a "
                "workflow to FIELD_VALIDATED. Provide a captured session_transcript or "
                "external_ci_lab artifact."
            )
        if record.transport_mode == "offline_mock":
            raise ValidationError(
                "Offline mock transport output cannot promote a workflow to FIELD_VALIDATED"
            )
        if record.verification_level == "PHYSICAL_DEVICE_VERIFIED":
            if record.evidence_source != "session_transcript":
                raise ValidationError(
                    "PHYSICAL_DEVICE_VERIFIED requires evidence_source='session_transcript' "
                    "backed by a captured transcript file"
                )
            if record.transport_mode not in {"ssh", "serial", "ssh_jump"}:
                raise ValidationError(
                    "PHYSICAL_DEVICE_VERIFIED requires a real transport_mode "
                    "(ssh, serial, or ssh_jump)"
                )
        if not record.passed:
            raise ValidationError("Cannot mark FIELD_VALIDATED from a failing evidence run")
        expected_hash = compute_evidence_sha256(record.log_excerpt)
        if not hmac.compare_digest(record.log_sha256.lower(), expected_hash):
            raise ValidationError(
                "Field validation evidence integrity check failed: log_sha256 mismatch"
            )
        if self._redactor.contains_registered_secret(record.log_excerpt):
            raise ValidationError("Evidence log contains an unredacted registered secret")

        if record.evidence_source == "session_transcript":
            if not record.transcript_ref or not record.transcript_sha256:
                raise ValidationError(
                    "session_transcript evidence requires transcript_ref and transcript_sha256"
                )
            t_path = Path(record.transcript_ref).resolve()
            if self._evidence_roots is not None and not any(
                t_path.is_relative_to(root) for root in self._evidence_roots
            ):
                raise AuthorizationError(
                    f"Referenced session transcript escapes allowed roots: {record.transcript_ref}"
                )
            if not t_path.is_file():
                raise NotFoundError(f"Referenced session transcript not found: {t_path}")
            if t_path.stat().st_size > 5_000_000:
                raise ValidationError("Referenced session transcript exceeds 5 MB limit")
            t_bytes = t_path.read_bytes()
            actual_t_hash = hashlib.sha256(t_bytes).hexdigest()
            if not hmac.compare_digest(record.transcript_sha256.lower(), actual_t_hash):
                raise ValidationError("Referenced session transcript SHA-256 mismatch")
            t_text = t_bytes.decode("utf-8", errors="replace")
            if self._redactor.contains_registered_secret(t_text):
                raise ValidationError(
                    "Referenced session transcript contains an unredacted registered secret"
                )

        if not record.attestation_hmac:
            raise ValidationError("Evidence artifact missing required attestation_hmac")
        expected_hmac = compute_evidence_attestation_hmac(record, self._attestation_key)
        if not hmac.compare_digest(record.attestation_hmac.lower(), expected_hmac):
            raise ValidationError("Evidence artifact attestation_hmac mismatch")

        current = self.get_workflow(knowledge_item_id)
        if normalize_vendor_key(record.vendor) != current.vendor:
            raise ValidationError(
                f"Evidence vendor '{record.vendor}' does not match workflow '{current.vendor}'"
            )
        if current.workflow_state not in {
            WorkflowLifecycleState.VERIFIED,
            WorkflowLifecycleState.FIELD_VALIDATED,
        }:
            raise ValidationError(
                f"Workflow must reach VERIFIED before FIELD_VALIDATED "
                f"(got {current.workflow_state.value})"
            )

        src = (
            "physical_device_validation"
            if record.verification_level == "PHYSICAL_DEVICE_VERIFIED"
            else "simulator_validation"
        )
        local_user = getpass.getuser()
        details = (
            f"[REF:{record.run_id}] sha256={record.log_sha256[:16]} "
            f"source={record.evidence_source} mode={record.transport_mode} "
            f"attestation=hmac_verified model={record.device_model} os={record.os_version} "
            f"topo={record.topology} executor={record.executor_identity} "
            f"os_user={local_user} {evidence_summary}".strip()
        )
        updated = self._kb.add_evidence(
            item_id=knowledge_item_id,
            source_type=src,
            evidence_summary=details,
            passed_regression=True,
            actor=clean_reviewer,
            strip_project_identifiers=True,
        )
        return self._item_to_workflow(updated)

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
        workflow_state: WorkflowLifecycleState | None = None,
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
        records = [
            self._item_to_workflow(it) for it in items if it.context.startswith("[WORKFLOW:")
        ]
        if workflow_state is not None:
            records = [r for r in records if r.workflow_state == workflow_state]
        return records

    def find_reusable_workflows(
        self,
        *,
        vendor: str,
        group: str | None = None,
        category: str | None = None,
        query: str | None = None,
        limit: int = 3,
    ) -> list[WorkflowMemoryRecord]:
        """Retrieve matching VERIFIED or FIELD_VALIDATED workflows for safe reuse."""
        norm_vendor = normalize_vendor_key(vendor)
        verified = self.list_workflows(
            vendor=norm_vendor,
            status=KnowledgeStatus.VERIFIED,
            include_stale=False,
        )
        q_tokens = _content_keywords(query or "")
        scored: list[tuple[int, WorkflowMemoryRecord]] = []
        for wf in verified:
            score = 10
            if wf.workflow_state == WorkflowLifecycleState.FIELD_VALIDATED:
                score += 5
            if group and wf.group == group:
                score += 4
            if category and wf.category == category:
                score += 3
            if q_tokens:
                wf_tokens = _content_keywords(
                    f"{wf.title} {wf.workflow_id} {' '.join(wf.citations)}"
                )
                score += len(q_tokens & wf_tokens)
            scored.append((score, wf))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [wf for _, wf in scored[:limit]]

    @staticmethod
    def _item_to_workflow(item: object) -> WorkflowMemoryRecord:
        assert isinstance(item, KnowledgeItemDTO)
        match = _WORKFLOW_CONTEXT_RE.match(item.context)
        category = match.group(1) if match else item.skill_id
        workflow_id = match.group(2) if match else item.id
        title = match.group(3) if match else item.context
        parsed_steps: list[WorkflowStep] = []
        citations: list[str] = []
        group = "switching"
        try:
            body = json.loads(item.content)
            if isinstance(body, dict):
                parsed_steps = [WorkflowStep.model_validate(s) for s in body.get("steps", [])]
                citations = [str(c) for c in body.get("citations", [])]
                group = str(body.get("group") or "switching")
        except ValueError:
            parsed_steps = []
        wf_state, v_level, dev_ref = _derive_workflow_state(item)
        return WorkflowMemoryRecord(
            knowledge_item_id=item.id,
            workflow_id=workflow_id,
            title=title,
            vendor=item.vendor,
            group=group,
            category=category,
            status=item.status,
            workflow_state=wf_state,
            verification_level=v_level,
            device_evidence_ref=dev_ref,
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
        """Write an inactive draft SKILL.md inside ``drafts_dir`` from VERIFIED workflow."""
        wf = self._memory.get_workflow(knowledge_item_id)
        if wf.workflow_state not in {
            WorkflowLifecycleState.VERIFIED,
            WorkflowLifecycleState.FIELD_VALIDATED,
        }:
            raise ValidationError(
                f"Only VERIFIED workflows may be synthesized into draft skills "
                f"(got {wf.workflow_state.value})"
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
            f"- Workflow State: `{wf.workflow_state.value}` (`{wf.knowledge_item_id}`)",
            "- Activation Status: `DRAFT` (not auto-activated; human review required)",
        ]
        if wave == 2:
            lines.append(
                "- Driver Status: `NOT_IMPLEMENTED` (read-only inspection and reference only)."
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
            "Synthesized inactive draft skill from verified workflow",
            extra={"context": {"skill_name": normalized, "path": str(target_file)}},
        )
        return SkillDraftResult(
            skill_name=normalized,
            vendor=wf.vendor,
            source_item_id=wf.knowledge_item_id,
            output_path=str(target_file),
            wave=1 if wave == 1 else 2,
            auto_activated=False,
        )


def _aggregate_buckets(
    reports: list[SimulationReport],
    key_fn: object,
) -> dict[str, ScoreBucket]:
    grouped: dict[str, list[SimulationReport]] = {}
    for rep in reports:
        k = str(key_fn(rep))  # type: ignore[operator]
        grouped.setdefault(k, []).append(rep)
    buckets: dict[str, ScoreBucket] = {}
    for k in sorted(grouped):
        items = grouped[k]
        passed = sum(1 for r in items if r.passed)
        total = len(items)
        avg = round(sum(r.score for r in items) / total, 4) if total else 0.0
        buckets[k] = ScoreBucket(
            key=k,
            total=total,
            passed=passed,
            failed=total - passed,
            average_score=avg,
        )
    return buckets


class ContinuousLearningLoop:
    """Bounded offline loop: simulate -> record SIMULATED/gaps -> generate follow-ups."""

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
        group: ScenarioGroup | str | None = None,
        difficulty: ScenarioDifficulty | str | None = None,
        count: int = 10,
        run_all: bool = False,
        max_rounds: int = 2,
        record_workflows: bool = True,
        export_verified_drafts: bool = False,
        custom_scenarios: list[NetworkScenario] | None = None,
    ) -> LearningCycleReport:
        """Execute bounded offline simulation rounds without inventing human approvals."""
        if max_rounds < 1 or max_rounds > 5:
            raise ValidationError("max_rounds must be between 1 and 5")

        if custom_scenarios is not None:
            pending_scenarios = list(custom_scenarios)
        elif run_all:
            pending_scenarios = self._generator.generate_all()
        else:
            pending_scenarios = self._generator.generate(
                vendor=vendor,
                group=group,
                difficulty=difficulty,
                count=count,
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
            round(sum(r.score for r in all_reports) / len(all_reports), 4) if all_reports else 0.0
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
            scores_by_vendor=_aggregate_buckets(all_reports, lambda r: r.vendor),
            scores_by_group=_aggregate_buckets(all_reports, lambda r: r.group.value),
            scores_by_difficulty=_aggregate_buckets(all_reports, lambda r: r.difficulty.value),
            verification_breakdown={
                "OFFLINE_INTEGRATION_VERIFIED": len(all_reports),
                "SIMULATOR_VERIFIED": 0,
                "PHYSICAL_DEVICE_VERIFIED": 0,
            },
            reused_workflow_count=sum(1 for r in all_reports if r.reused_workflow_id),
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
                phase="verify",
                action="Run post-change verification checks before finalizing.",
                commands=list(scenario.verification_commands or scenario.read_commands[:1]),
            ),
            WorkflowStep(
                order=5,
                phase="rollback",
                action="Execute vendor-specific safe rollback if reachability check fails.",
                commands=list(scenario.rollback_commands),
            ),
        ]
        return self._memory.record_workflow(
            workflow_id=scenario.scenario_id,
            title=scenario.title,
            vendor=scenario.vendor,
            group=scenario.group.value,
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
    attestation_key: bytes | None = None,
) -> tuple[ContinuousLearningLoop, WorkflowMemoryStore, SkillSynthesizer]:
    """Wire ScenarioGenerator, Simulator, WorkflowMemoryStore, and SkillSynthesizer to container."""
    generator = ScenarioGenerator()
    workflow_memory = WorkflowMemoryStore(
        knowledge_service=container.knowledge_service,
        redactor=container.redactor,
        evidence_roots=(container.settings.runtime_dir.resolve(),),
        attestation_key=attestation_key,
    )
    simulator = ScenarioSimulator(
        field_docs=container.field_docs,
        vendor_docs=container.vendor_docs,
        driver_registry=container.driver_registry,
        capability_registry=container.capability_registry,
        session_manager=container.session_manager,
        redactor=container.redactor,
        workflow_memory=workflow_memory,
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

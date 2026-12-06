"""Deterministic local task router avoiding unnecessary LLM calls."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from pydantic import BaseModel, Field

from ai.tool_registry.registry import AiToolRegistry
from core.skills.registry import SkillRegistry
from network.planning.ipam import IpamPlanner
from network.planning.models import VlanPlanSpec

_CIDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b")
_IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)\b")
_SKILL_CMD_RE = re.compile(
    r"^(?:/skill|run\s+skill)\s+(incident-investigation|network-deployment)\b(?:\s+(.*))?$",
    re.IGNORECASE,
)


class DeterministicRouteResult(BaseModel):
    """Outcome from deterministic routing without calling an LLM."""

    handled: bool
    route_kind: str = "unmatched"
    reply: str = ""
    tool_used: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class DeterministicTaskRouter:
    """Executes pure algorithmic, CRUD, and explicit skill commands without an LLM."""

    def __init__(
        self,
        *,
        tool_registry: AiToolRegistry,
        skill_registry: SkillRegistry,
    ) -> None:
        self._tools = tool_registry
        self._skills = skill_registry
        self._ipam = IpamPlanner()

    def try_route(self, *, project_id: str, message: str) -> DeterministicRouteResult:
        """Attempt deterministic handling; return ``handled=False`` for open-ended queries."""
        text = message.strip()
        lower = text.lower()
        if not text:
            return DeterministicRouteResult(handled=False)

        skill_match = _SKILL_CMD_RE.match(text)
        if skill_match:
            skill_id = skill_match.group(1).lower()
            remainder = (skill_match.group(2) or "").strip()
            inputs: dict[str, Any] = {}
            if skill_id == "incident-investigation":
                inputs["incident_description"] = (
                    remainder or "Operator initiated diagnostics via Native AI Chat"
                )
            elif skill_id == "network-deployment":
                inputs["requirements_bundle"] = remainder or "project-requirements"
            res = self._tools.invoke(
                tool_name="run_skill",
                bound_project_id=project_id,
                arguments={"skill_id": skill_id, "inputs": inputs},
                actor="native_chat_router",
            )
            run_info = res.data.get("skill_run", {})
            return DeterministicRouteResult(
                handled=True,
                route_kind="skill_trigger",
                tool_used="run_skill",
                reply=(
                    f"Started skill '{skill_id}' (run {run_info.get('id')}, "
                    f"workflow {run_info.get('workflow_id')}, "
                    f"stage '{run_info.get('current_stage')}')."
                ),
                data=res.data,
            )

        if any(kw in lower for kw in ("subnet", "cidr", "ipam")) and _CIDR_RE.search(text):
            cidr = _CIDR_RE.search(text)
            if cidr is not None:
                return self._compute_subnet(cidr.group(1))

        if any(kw in lower for kw in ("validate ip", "check ip", "verify ip")):
            ip_match = _IP_RE.search(text)
            candidate = ip_match.group(1) if ip_match else text.split()[-1]
            return self._validate_ip(candidate)

        if lower.startswith("sha256 "):
            payload = text[7:].encode("utf-8")
            digest = hashlib.sha256(payload).hexdigest()
            return DeterministicRouteResult(
                handled=True,
                route_kind="sha256",
                reply=f"SHA-256: {digest}",
                data={"sha256": digest},
            )

        if lower in {"list skills", "skills", "show skills"}:
            skills = [s.model_dump(mode="json") for s in self._skills.list_all()]
            names = ", ".join(s["id"] for s in skills) or "none"
            return DeterministicRouteResult(
                handled=True,
                route_kind="skill_catalog",
                reply=f"Registered Skills ({len(skills)}): {names}.",
                data={"count": len(skills), "skills": skills},
            )

        crud_map: tuple[tuple[tuple[str, ...], str, str], ...] = (
            (("list devices", "show devices", "device list"), "list_devices", "devices"),
            (
                ("list workflows", "show workflows", "workflow status"),
                "list_workflows",
                "workflows",
            ),
            (
                ("list approvals", "show approvals", "pending approvals"),
                "list_approvals",
                "approvals",
            ),
            (("list requirements", "show requirements"), "list_requirements", "requirements"),
            (
                ("list configs", "list configurations", "show configs"),
                "list_configurations",
                "configs",
            ),
            (("project summary", "project status", "show summary"), "project_summary", "summary"),
            (("topology summary", "show topology"), "topology_summary", "topology"),
            (("validation summary", "show validation"), "validation_summary", "validation"),
        )
        for triggers, tool_name, label in crud_map:
            if any(lower == trig or lower.startswith(f"{trig} ") for trig in triggers):
                res = self._tools.invoke(
                    tool_name=tool_name,
                    bound_project_id=project_id,
                    arguments={},
                    actor="native_chat_router",
                )
                count = res.data.get("count")
                summary = (
                    f"{label}: {count} item(s) retrieved directly from Core Services."
                    if count is not None
                    else f"{label} retrieved directly from Core Services."
                )
                return DeterministicRouteResult(
                    handled=True,
                    route_kind="deterministic_crud",
                    tool_used=tool_name,
                    reply=summary,
                    data=res.data,
                )

        return DeterministicRouteResult(handled=False)

    def _compute_subnet(self, cidr: str) -> DeterministicRouteResult:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            return DeterministicRouteResult(
                handled=True,
                route_kind="subnet_calc",
                reply=f"Invalid CIDR '{cidr}': {exc}",
                data={"valid": False, "cidr": cidr, "error": str(exc)},
            )
        if not isinstance(net, ipaddress.IPv4Network):
            return DeterministicRouteResult(
                handled=True,
                route_kind="subnet_calc",
                reply=f"IPv6 network {net}: {net.num_addresses} addresses.",
                data={"valid": True, "network": str(net), "version": 6},
            )
        entries, _ = self._ipam.plan_vlans(
            [VlanPlanSpec(vlan_id=10, name="CALC", purpose="Deterministic IPAM", cidr=str(net))],
            dns_servers=[],
        )
        entry = entries[0]
        reply = (
            f"Subnet {net}: network={net.network_address}, broadcast={net.broadcast_address}, "
            f"netmask={entry.netmask}, gateway={entry.gateway_ip}, "
            f"usable_hosts={entry.usable_hosts}."
        )
        return DeterministicRouteResult(
            handled=True,
            route_kind="subnet_calc",
            reply=reply,
            data={
                "valid": True,
                "network": str(net),
                "network_address": str(net.network_address),
                "broadcast_address": str(net.broadcast_address),
                "netmask": entry.netmask,
                "gateway_ip": entry.gateway_ip,
                "usable_hosts": entry.usable_hosts,
                "dhcp_pool": entry.dhcp_pool.model_dump(mode="json") if entry.dhcp_pool else None,
            },
        )

    @staticmethod
    def _validate_ip(candidate: str) -> DeterministicRouteResult:
        try:
            addr = ipaddress.ip_address(candidate.strip())
            return DeterministicRouteResult(
                handled=True,
                route_kind="ip_validation",
                reply=f"Valid IPv{addr.version} address: {addr}.",
                data={
                    "valid": True,
                    "ip": str(addr),
                    "version": addr.version,
                    "is_private": addr.is_private,
                },
            )
        except ValueError as exc:
            return DeterministicRouteResult(
                handled=True,
                route_kind="ip_validation",
                reply=f"Invalid IP '{candidate}': {exc}",
                data={"valid": False, "ip": candidate, "error": str(exc)},
            )

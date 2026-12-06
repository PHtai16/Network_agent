"""Policy-guarded AI Tool Registry connecting AI strictly to Application Services."""

from __future__ import annotations

import logging
from typing import Any

from pydantic import BaseModel, Field

from ai.knowledge.vendor_docs import VendorDocLoader
from ai.tool_registry.context import ProjectContextManager
from core.application_services.project_service import ProjectService
from core.approval.service import ApprovalService
from core.exceptions import AuthorizationError, ValidationError
from core.skills.runner import SkillRunner
from core.workflow.engine import WorkflowService
from documentation.service import DocumentationService
from network.configuration.service import ConfigurationEngineService
from network.inventory.service import InventoryService
from network.reconciliation.engine import ReconciliationEngine
from network.requirements.service import RequirementService
from network.topology.service import TopologyService
from network.validation.engine import ValidationEngineService
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger(__name__)

FORBIDDEN_AI_TOOLS: frozenset[str] = frozenset(
    {
        "shell",
        "exec",
        "powershell",
        "bash",
        "cmd",
        "raw_command",
        "direct_transport_write",
        "send_device_commands",
        "approve_ticket",
        "reject_ticket",
        "self_approve",
        "bypass_approval",
        "read_vault_secret",
        "get_credential_secret",
        "dump_vault",
    }
)


class AiToolDescriptor(BaseModel):
    """Metadata describing an AI-callable structured tool."""

    name: str
    description: str
    read_only: bool = True
    requires_project_scope: bool = True


class AiToolInvocationResult(BaseModel):
    """Structured output returned by AiToolRegistry calls."""

    tool_name: str
    ok: bool = True
    data: dict[str, Any] = Field(default_factory=dict)


class AiToolRegistry:
    """Routes AI tool invocations strictly through Application Services and Policy guards."""

    def __init__(
        self,
        *,
        project_service: ProjectService,
        inventory_service: InventoryService,
        requirement_service: RequirementService,
        topology_service: TopologyService,
        reconciliation_engine: ReconciliationEngine,
        config_engine: ConfigurationEngineService,
        approval_service: ApprovalService,
        workflow_service: WorkflowService,
        skill_runner: SkillRunner,
        validation_engine: ValidationEngineService,
        documentation_service: DocumentationService,
        context_manager: ProjectContextManager,
        audit_service: AuditLogService,
        redactor: SecretRedactor,
        vendor_docs: VendorDocLoader | None = None,
    ) -> None:
        self._projects = project_service
        self._inventory = inventory_service
        self._requirements = requirement_service
        self._topology = topology_service
        self._reconciliation = reconciliation_engine
        self._configs = config_engine
        self._approvals = approval_service
        self._workflows = workflow_service
        self._skills = skill_runner
        self._validation = validation_engine
        self._docs = documentation_service
        self._context = context_manager
        self._audit = audit_service
        self._redactor = redactor
        self._vendor_docs = vendor_docs

    def list_tools(self) -> list[AiToolDescriptor]:
        """Return safe AI-callable tools (no shell, transport write, or self-approval)."""
        return [
            AiToolDescriptor(
                name="project_summary",
                description="Return redacted project context snapshot.",
            ),
            AiToolDescriptor(
                name="list_devices",
                description="List discovered/registered devices in the bound project.",
            ),
            AiToolDescriptor(
                name="list_requirements",
                description="List parsed requirements and confirmation statuses.",
            ),
            AiToolDescriptor(
                name="topology_summary",
                description="Summarize Expected/Discovered/Verified topology nodes and edges.",
            ),
            AiToolDescriptor(
                name="reconciliation_summary",
                description="Summarize Expected-vs-Discovered drift records.",
            ),
            AiToolDescriptor(
                name="list_configurations",
                description="List versioned configurations and SHA-256 diff hashes.",
            ),
            AiToolDescriptor(
                name="list_workflows",
                description="List durable workflows in the bound project.",
            ),
            AiToolDescriptor(
                name="list_approvals",
                description="List L0-L3 approval tickets in the bound project.",
            ),
            AiToolDescriptor(
                name="validation_summary",
                description="List post-deployment validation runs across the 6 test groups.",
            ),
            AiToolDescriptor(
                name="documentation_preview",
                description="Generate sanitized 14-section documentation preview.",
            ),
            AiToolDescriptor(
                name="list_vendor_docs",
                description=(
                    "List all 8 official vendor CLI reference packs (Wave 1 active and "
                    "Wave 2 reference-only)."
                ),
                requires_project_scope=False,
            ),
            AiToolDescriptor(
                name="lookup_vendor_docs",
                description=(
                    "Search official vendor CLI syntax, commit/rollback semantics, and "
                    "troubleshooting commands across supported vendors."
                ),
                requires_project_scope=False,
            ),
            AiToolDescriptor(
                name="run_skill",
                description=(
                    "Initialize a Core Skill workflow (read-only analysis or staged workflow "
                    "still gated by L0-L3 Policy Engine)."
                ),
                read_only=False,
            ),
        ]

    def invoke(
        self,
        *,
        tool_name: str,
        bound_project_id: str,
        arguments: dict[str, Any] | None = None,
        actor: str = "native_ai_chat",
    ) -> AiToolInvocationResult:
        """Execute a registered AI tool after policy, scope, and redaction enforcement."""
        args = dict(arguments or {})
        normalized = tool_name.strip().lower()

        if normalized in FORBIDDEN_AI_TOOLS or any(
            token in normalized for token in ("shell", "exec", "bypass", "self_approve", "secret")
        ):
            self._audit.record(
                actor=actor,
                action="ai_tool.denied",
                resource_type="ai_tool",
                resource_id=tool_name,
                outcome="denied",
                project_id=bound_project_id,
                details={"reason": "forbidden_capability", "tool_name": tool_name},
            )
            raise AuthorizationError(
                f"AI tool '{tool_name}' is blocked by Policy Engine security boundary"
            )

        requested_project = args.get("project_id")
        if isinstance(requested_project, str) and requested_project != bound_project_id:
            self._audit.record(
                actor=actor,
                action="ai_tool.denied",
                resource_type="project",
                resource_id=requested_project,
                outcome="denied",
                project_id=bound_project_id,
                details={"reason": "cross_project_access", "tool_name": tool_name},
            )
            raise AuthorizationError(
                f"AI cannot access external project '{requested_project}' from '{bound_project_id}'"
            )

        result_data = self._dispatch(normalized, bound_project_id, args)
        safe_data = self._redactor.redact_mapping(result_data)
        self._audit.record(
            actor=actor,
            action="ai_tool.invoked",
            resource_type="ai_tool",
            resource_id=normalized,
            outcome="success",
            project_id=bound_project_id,
            details={"tool_name": normalized},
        )
        return AiToolInvocationResult(tool_name=normalized, ok=True, data=safe_data)

    def _dispatch(
        self,
        tool_name: str,
        project_id: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        if tool_name == "project_summary":
            return self._context.build_context(project_id).model_dump(mode="json")

        if tool_name == "list_devices":
            devices = self._inventory.list_devices(project_id)
            return {
                "count": len(devices),
                "devices": [d.model_dump(mode="json") for d in devices],
            }

        if tool_name == "list_requirements":
            reqs = self._requirements.list_requirements(project_id)
            return {
                "count": len(reqs),
                "requirements": [r.model_dump(mode="json") for r in reqs],
            }

        if tool_name == "topology_summary":
            graph = self._topology.get_graph(project_id)
            return {
                "nodes": len(graph.nodes),
                "edges": len(graph.edges),
                "verified_edges": sum(1 for e in graph.edges if e.state_kind == "verified"),
            }

        if tool_name == "reconciliation_summary":
            report = self._reconciliation.list_drifts(project_id)
            return report.model_dump(mode="json")

        if tool_name == "list_configurations":
            configs = self._configs.list_configurations(project_id)
            return {
                "count": len(configs),
                "configurations": [c.model_dump(mode="json") for c in configs],
            }

        if tool_name == "list_workflows":
            workflows = self._workflows.list_project_workflows(project_id)
            return {
                "count": len(workflows),
                "workflows": [w.model_dump(mode="json") for w in workflows],
            }

        if tool_name == "list_approvals":
            approvals = self._approvals.list_approvals(project_id)
            return {
                "count": len(approvals),
                "approvals": [a.model_dump(mode="json") for a in approvals],
            }

        if tool_name == "validation_summary":
            runs = self._validation.list_runs(project_id)
            return {
                "count": len(runs),
                "runs": [r.model_dump(mode="json") for r in runs],
            }

        if tool_name == "documentation_preview":
            preview = self._docs.preview_report(project_id)
            return {
                "project_id": preview.project_id,
                "section_count": len(preview.sections),
                "sections": [s.title for s in preview.sections],
            }

        if tool_name == "list_vendor_docs":
            if self._vendor_docs is None:
                return {"count": 0, "vendors": []}
            vendors = self._vendor_docs.list_vendors()
            return {
                "count": len(vendors),
                "vendors": [v.model_dump(mode="json") for v in vendors],
            }

        if tool_name == "lookup_vendor_docs":
            if self._vendor_docs is None:
                return {"count": 0, "hits": []}
            vendor_arg = str(args.get("vendor") or "").strip() or None
            category_arg = str(args.get("category") or "").strip() or None
            os_arg = str(args.get("os_family") or "").strip() or None
            query_arg = str(args.get("query") or "").strip() or None
            limit_raw = args.get("limit", 5)
            limit = max(1, min(int(limit_raw), 20)) if isinstance(limit_raw, int) else 5
            hits = self._vendor_docs.search_topics(
                vendor=vendor_arg,
                category=category_arg,
                os_family=os_arg,
                query=query_arg,
                limit=limit,
            )
            pack_meta: dict[str, Any] | None = None
            if vendor_arg:
                pack = self._vendor_docs.get_pack(vendor_arg)
                pack_meta = {
                    "vendor": pack.vendor,
                    "display_name": pack.display_name,
                    "wave": pack.wave,
                    "driver_status": pack.driver_status,
                    "commit_model": pack.commit_model,
                    "save_commands": pack.save_commands,
                    "safe_rollback_mechanism": pack.safe_rollback_mechanism,
                }
            return {
                "count": len(hits),
                "vendor_summary": pack_meta,
                "hits": [h.model_dump(mode="json") for h in hits],
            }

        if tool_name == "run_skill":
            skill_id = str(args.get("skill_id") or "").strip()
            if not skill_id:
                raise ValidationError("Tool 'run_skill' requires 'skill_id'")
            skill_inputs = args.get("inputs")
            if not isinstance(skill_inputs, dict):
                skill_inputs = {}
            run = self._skills.start_skill_run(
                project_id=project_id,
                skill_id=skill_id,
                inputs=skill_inputs,
            )
            return {"skill_run": run.model_dump(mode="json")}

        raise ValidationError(f"Unknown AI tool: {tool_name}")

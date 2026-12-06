"""Official Layer 2 standalone JSON-RPC 2.0 stdio MCP Server for NEA."""

from __future__ import annotations

import json
import logging
import sys
import uuid
from collections.abc import Callable
from typing import IO, Any, BinaryIO

from pydantic import BaseModel, Field
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import select

from apps.mcp_server.security import MCPPolicyError, MCPSecurityGuard
from configs.settings import load_settings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.approval.service import ApprovalLevel, CreateApprovalRequest
from core.exceptions import NEAError, NotFoundError, ValidationError
from database.models.entities import DeviceFactModel, KnowledgeItemModel
from database.session import session_scope
from documentation.service import DocumentationFormat
from network.deployment.engine import DeploymentExecutionRequest
from network.planning.models import NetworkBlueprint, NetworkPlanRequest
from network.recovery.models import RollbackEligibilityRequest
from network.validation.models import ValidationRunRequest

logger = logging.getLogger("nea.mcp.server")

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2024-11-05"


class _ListProjectsArgs(BaseModel):
    include_archived: bool = False


class _ProjectIdArgs(BaseModel):
    project_id: str = Field(min_length=1)


class _CreateProjectArgs(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    environment: str = Field(default="lab", pattern="^(lab|production)$")


class _DeviceFactsArgs(BaseModel):
    project_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)


class _ImportRequirementTextArgs(BaseModel):
    project_id: str = Field(min_length=1)
    filename: str = Field(default="mcp_requirement.txt", min_length=3, max_length=255)
    content_text: str = Field(min_length=1)


class _GenerateBlueprintArgs(BaseModel):
    request: NetworkPlanRequest


class _RenderConfigArgs(BaseModel):
    project_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    blueprint: dict[str, Any] | None = None
    allow_unreconciled: bool = False


class _ConfigDiffArgs(BaseModel):
    project_id: str = Field(min_length=1)
    version_id: str = Field(min_length=1)


class _SkillIdArgs(BaseModel):
    skill_id: str = Field(min_length=1)


class _RunSkillArgs(BaseModel):
    project_id: str = Field(min_length=1)
    skill_id: str = Field(min_length=1)
    inputs: dict[str, Any] = Field(default_factory=dict)


class _WorkflowStatusArgs(BaseModel):
    workflow_id: str = Field(min_length=1)


class _RequestApprovalArgs(BaseModel):
    project_id: str = Field(min_length=1)
    workflow_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    config_version_id: str = Field(min_length=1)
    approval_level: ApprovalLevel = ApprovalLevel.L2
    diff_hash: str = Field(min_length=8)


class _ExecuteDeploymentArgs(BaseModel):
    project_id: str = Field(min_length=1)
    workflow_id: str = Field(min_length=1)
    primary_approval_id: str = Field(min_length=1)
    environment_mode: str = "lab"
    items: list[dict[str, Any]] = Field(min_length=1)


class _DeploymentStatusArgs(BaseModel):
    project_id: str = Field(min_length=1)
    deployment_id: str = Field(min_length=1)


class _RunValidationArgs(BaseModel):
    project_id: str = Field(min_length=1)
    offline_only: bool = True
    deployment_id: str | None = None
    workflow_id: str | None = None


class _CheckRollbackArgs(BaseModel):
    project_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    has_out_of_band_access: bool = False
    management_reachable: bool = True
    affects_management_plane: bool = False


class _ExportDocArgs(BaseModel):
    project_id: str = Field(min_length=1)
    format: DocumentationFormat = DocumentationFormat.JSON


class _SearchKnowledgeArgs(BaseModel):
    skill_id: str | None = None
    vendor: str | None = None
    model: str | None = None
    firmware: str | None = None
    status: str | None = None
    include_stale: bool = False


class _SubmitKnowledgeCandidateArgs(BaseModel):
    skill_id: str = "generic"
    vendor: str = "generic"
    model: str = "generic"
    firmware: str = "any"
    context: str = Field(min_length=1, max_length=2000)
    content: str = Field(min_length=1, max_length=8000)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class _MCPToolSpec:
    def __init__(
        self,
        *,
        name: str,
        description: str,
        args_model: type[BaseModel] | None,
        handler: Callable[[dict[str, Any]], Any],
    ) -> None:
        self.name = name
        self.description = description
        self.args_model = args_model
        self.handler = handler

    def to_mcp_descriptor(self) -> dict[str, Any]:
        schema = (
            self.args_model.model_json_schema()
            if self.args_model is not None
            else {"type": "object", "properties": {}, "additionalProperties": False}
        )
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": schema,
        }


class NEAMCPServer:
    """Layer 2 MCP Server bridging external AI clients strictly to Application Services."""

    def __init__(self, container: AppContainer) -> None:
        self._container = container
        self._guard = MCPSecurityGuard(
            audit_service=container.audit_service,
            redactor=container.redactor,
        )
        self._tools: dict[str, _MCPToolSpec] = {}
        self._register_tools()

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool definitions across all 9 NEA resource groups."""
        return [self._tools[name].to_mcp_descriptor() for name in sorted(self._tools)]

    def handle_request(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request and return the response frame (or None)."""
        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if payload.get("jsonrpc") != JSONRPC_VERSION or not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid JSON-RPC 2.0 request")

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "nea-mcp-server", "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )

        if method == "ping":
            return self._ok(req_id, {"status": "ok"})

        if method == "tools/list":
            return self._ok(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "tools/call params must be an object")
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._error(
                    req_id, -32602, "tools/call requires string name and object args"
                )
            return self._invoke_tool(req_id, tool_name, arguments)

        return self._error(req_id, -32601, f"Unknown MCP method: {method}")

    def serve_streams(self, input_stream: BinaryIO, output_stream: BinaryIO) -> None:
        """Read newline-delimited JSON-RPC frames from ``input_stream`` and write to output."""
        while True:
            raw_line = input_stream.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._write_frame(
                    output_stream,
                    self._error(None, -32700, "Parse error: invalid JSON frame"),
                )
                continue
            if not isinstance(msg, dict):
                self._write_frame(
                    output_stream,
                    self._error(None, -32600, "Request frame must be a JSON object"),
                )
                continue
            response = self.handle_request(msg)
            if response is not None:
                self._write_frame(output_stream, response)

    @staticmethod
    def _write_frame(output_stream: BinaryIO, payload: dict[str, Any]) -> None:
        encoded = (json.dumps(payload, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        output_stream.write(encoded)
        output_stream.flush()

    def _invoke_tool(
        self,
        req_id: Any,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        project_id = arguments.get("project_id")
        scoped_project = project_id if isinstance(project_id, str) else None
        try:
            self._guard.assert_tool_allowed(
                tool_name=tool_name,
                project_id=scoped_project,
            )
            spec = self._tools.get(tool_name)
            if spec is None:
                self._guard.record_invocation(
                    tool_name=tool_name,
                    outcome="error",
                    project_id=scoped_project,
                    details={"reason": "unknown_tool"},
                )
                return self._error(req_id, -32601, f"Unknown NEA MCP tool: {tool_name}")

            validated_args: dict[str, Any] = {}
            if spec.args_model is not None:
                model_obj = spec.args_model.model_validate(arguments)
                validated_args = model_obj.model_dump(mode="python")

            raw_result = spec.handler(validated_args)
            safe_result = self._guard.sanitize_output(raw_result)
            self._guard.record_invocation(
                tool_name=tool_name,
                outcome="success",
                project_id=scoped_project,
            )
            return self._ok(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(safe_result, ensure_ascii=False, default=str),
                        }
                    ],
                    "structuredContent": safe_result,
                    "isError": False,
                },
            )
        except MCPPolicyError as exc:
            return self._error(req_id, -32003, str(exc), data=exc.to_dict())
        except PydanticValidationError as exc:
            self._guard.record_invocation(
                tool_name=tool_name,
                outcome="validation_error",
                project_id=scoped_project,
                details={"errors": str(exc)},
            )
            return self._error(req_id, -32602, f"Invalid tool parameters: {exc}")
        except NEAError as exc:
            self._guard.record_invocation(
                tool_name=tool_name,
                outcome="denied" if exc.code.startswith(("AUTH", "APPROVAL")) else "error",
                project_id=scoped_project,
                details={"code": exc.code},
            )
            code = -32003 if exc.code.startswith(("AUTH", "APPROVAL")) else -32000
            return self._error(req_id, code, str(exc), data=exc.to_dict())
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unhandled error inside MCP tool '%s'", tool_name)
            return self._error(req_id, -32603, f"Internal MCP server error: {type(exc).__name__}")

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}

    @staticmethod
    def _error(
        req_id: Any,
        code: int,
        message: str,
        *,
        data: Any = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": err}

    def _register(
        self,
        *,
        name: str,
        description: str,
        args_model: type[BaseModel] | None,
        handler: Callable[[dict[str, Any]], Any],
    ) -> None:
        self._guard.assert_tool_allowed(tool_name=name)
        self._tools[name] = _MCPToolSpec(
            name=name,
            description=description,
            args_model=args_model,
            handler=handler,
        )

    def _register_tools(self) -> None:
        # 1. Projects
        self._register(
            name="nea_list_projects",
            description="List NEA projects (non-archived by default).",
            args_model=_ListProjectsArgs,
            handler=lambda a: {
                "projects": [
                    p.model_dump(mode="json")
                    for p in self._container.project_service.list_projects(
                        include_archived=a["include_archived"]
                    )
                ]
            },
        )
        self._register(
            name="nea_get_project",
            description="Get metadata and redacted summary context of one NEA project.",
            args_model=_ProjectIdArgs,
            handler=lambda a: self._container.project_context_manager.build_context(
                a["project_id"]
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_create_project",
            description="Create an isolated NEA Project via ProjectService.",
            args_model=_CreateProjectArgs,
            handler=lambda a: self._container.project_service.create_project(
                CreateProjectRequest(
                    name=a["name"],
                    description=a["description"],
                    environment=a["environment"],
                )
            ).model_dump(mode="json"),
        )

        # 2. Inventory & Discovery
        self._register(
            name="nea_list_devices",
            description="List devices registered/discovered inside a project.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "devices": [
                    d.model_dump(mode="json")
                    for d in self._container.inventory_service.list_devices(a["project_id"])
                ]
            },
        )
        self._register(
            name="nea_get_device_facts",
            description="Read collected hardware/OS facts for a device (secrets masked).",
            args_model=_DeviceFactsArgs,
            handler=self._handle_get_device_facts,
        )
        self._register(
            name="nea_list_hypotheses",
            description="List adaptive investigation hypotheses and evidence records.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "hypotheses": [
                    h.model_dump(mode="json")
                    for h in self._container.investigation_engine.list_hypotheses(a["project_id"])
                ]
            },
        )

        # 3. Requirements
        self._register(
            name="nea_list_requirements",
            description="List imported requirements and confirmation status.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "requirements": [
                    r.model_dump(mode="json")
                    for r in self._container.requirement_service.list_requirements(a["project_id"])
                ]
            },
        )
        self._register(
            name="nea_import_requirement_text",
            description="Import requirement text into a project with automatic secret redaction.",
            args_model=_ImportRequirementTextArgs,
            handler=self._handle_import_requirement_text,
        )

        # 4. Planning, Topology & Reconciliation
        self._register(
            name="nea_generate_blueprint",
            description="Compile deterministic Expected NetworkBlueprint (IPAM/VLAN/PPPoE check).",
            args_model=_GenerateBlueprintArgs,
            handler=lambda a: self._container.planning_service.build_blueprint(
                a["request"]
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_get_topology",
            description="Return Expected, Discovered, and Verified topology graph layers.",
            args_model=_ProjectIdArgs,
            handler=lambda a: self._container.topology_service.get_graph(
                a["project_id"]
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_run_reconciliation",
            description="Compare Expected vs Discovered state and return drift records.",
            args_model=_ProjectIdArgs,
            handler=lambda a: self._container.reconciliation_engine.list_drifts(
                a["project_id"]
            ).model_dump(mode="json"),
        )

        # 5. Configuration
        self._register(
            name="nea_render_configuration",
            description="Render vendor configuration candidate + SHA-256 diff + preflight check.",
            args_model=_RenderConfigArgs,
            handler=self._handle_render_config,
        )
        self._register(
            name="nea_list_configurations",
            description="List generated configurations and version metadata for a project.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "configurations": [
                    c.model_dump(mode="json")
                    for c in self._container.config_engine.list_configurations(a["project_id"])
                ]
            },
        )
        self._register(
            name="nea_get_configuration_diff",
            description=(
                "Inspect rendered config text, unified diff, and diff_hash for one version."
            ),
            args_model=_ConfigDiffArgs,
            handler=self._handle_get_config_diff,
        )

        # 6. Skills & Workflows
        self._register(
            name="nea_list_skills",
            description="List registered NEA Core Skills.",
            args_model=None,
            handler=lambda _a: {
                "skills": [
                    s.model_dump(mode="json") for s in self._container.skill_registry.list_all()
                ]
            },
        )
        self._register(
            name="nea_get_skill_manifest",
            description="Return full Skill Manifest and canonical workflow stages.",
            args_model=_SkillIdArgs,
            handler=lambda a: {
                "manifest": self._container.skill_registry.get(a["skill_id"]).model_dump(
                    mode="json"
                ),
                "stages": list(
                    self._container.skill_runner.get_stages_for_skill(a["skill_id"])
                ),
            },
        )
        self._register(
            name="nea_run_skill",
            description="Initialize a Core Skill run backed by durable Workflow & Policy Engine.",
            args_model=_RunSkillArgs,
            handler=lambda a: self._container.skill_runner.start_skill_run(
                project_id=a["project_id"],
                skill_id=a["skill_id"],
                inputs=a["inputs"],
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_list_workflows",
            description="List durable workflows inside a project.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "workflows": [
                    w.model_dump(mode="json")
                    for w in self._container.workflow_service.list_project_workflows(
                        a["project_id"]
                    )
                ]
            },
        )
        self._register(
            name="nea_get_workflow_status",
            description="Inspect durable workflow status, checkpoint, and stage.",
            args_model=_WorkflowStatusArgs,
            handler=lambda a: self._container.workflow_service.get_workflow(
                a["workflow_id"]
            ).model_dump(mode="json"),
        )

        # 7. Approval & Deployment (MCP cannot self-approve!)
        self._register(
            name="nea_list_approvals",
            description="List L0-L3 approval tickets for a project.",
            args_model=_ProjectIdArgs,
            handler=lambda a: {
                "approvals": [
                    item.model_dump(mode="json")
                    for item in self._container.approval_service.list_approvals(a["project_id"])
                ]
            },
        )
        self._register(
            name="nea_request_approval",
            description="Create a PENDING human approval ticket (requires human decision later).",
            args_model=_RequestApprovalArgs,
            handler=lambda a: self._container.approval_service.request_approval(
                a["project_id"],
                CreateApprovalRequest(
                    workflow_id=a["workflow_id"],
                    device_id=a["device_id"],
                    config_version_id=a["config_version_id"],
                    approval_level=a["approval_level"],
                    diff_hash=a["diff_hash"],
                ),
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_execute_deployment",
            description=(
                "Invoke DeploymentEngine with a human-approved approval_id; "
                "Policy Engine blocks missing, unapproved, or invalidated tokens."
            ),
            args_model=_ExecuteDeploymentArgs,
            handler=lambda a: self._container.deployment_engine.execute_deployment(
                DeploymentExecutionRequest.model_validate(a)
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_get_deployment_status",
            description="Inspect deployment steps and statuses inside a project.",
            args_model=_DeploymentStatusArgs,
            handler=self._handle_get_deployment_status,
        )

        # 8. Validation, Recovery & Documentation
        self._register(
            name="nea_run_validation",
            description="Execute post-change 6-group Validation Engine check.",
            args_model=_RunValidationArgs,
            handler=lambda a: self._container.validation_engine.run_validation(
                ValidationRunRequest.model_validate(a)
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_check_rollback_eligibility",
            description="Evaluate safe rollback eligibility and Manual Recovery Guide fallback.",
            args_model=_CheckRollbackArgs,
            handler=lambda a: self._container.recovery_manager.check_rollback_eligibility(
                RollbackEligibilityRequest.model_validate(a)
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_generate_documentation_preview",
            description="Generate sanitized 14-section handover report preview.",
            args_model=_ProjectIdArgs,
            handler=lambda a: self._container.documentation_service.preview_report(
                a["project_id"]
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_export_documentation",
            description="Export redacted documentation artifact (docx/pdf/xlsx/csv/svg/png/json).",
            args_model=_ExportDocArgs,
            handler=lambda a: self._container.documentation_service.export_document(
                project_id=a["project_id"],
                export_format=a["format"],
            ).model_dump(mode="json"),
        )

        # 9. Knowledge & Learning
        self._register(
            name="nea_search_knowledge",
            description="Search knowledge base filtered by skill, vendor, model, firmware, status.",
            args_model=_SearchKnowledgeArgs,
            handler=self._handle_search_knowledge,
        )
        self._register(
            name="nea_submit_learning_candidate",
            description="Submit a sanitized learning candidate (starts at EXPERIMENTAL only).",
            args_model=_SubmitKnowledgeCandidateArgs,
            handler=self._handle_submit_learning_candidate,
        )

    def _handle_get_device_facts(self, args: dict[str, Any]) -> dict[str, Any]:
        dev = self._container.inventory_service.get_device(args["project_id"], args["device_id"])
        with session_scope(self._container.session_factory) as db:
            facts = db.scalars(
                select(DeviceFactModel)
                .where(DeviceFactModel.device_id == dev.id)
                .order_by(DeviceFactModel.collected_at.desc())
            ).all()
            fact_rows = [
                {
                    "id": f.id,
                    "serial_number": f.serial_number,
                    "uptime_seconds": f.uptime_seconds,
                    "facts": json.loads(f.facts_json),
                    "collected_at": f.collected_at.isoformat(),
                }
                for f in facts
            ]
        return {"device": dev.model_dump(mode="json"), "facts": fact_rows}

    def _handle_import_requirement_text(self, args: dict[str, Any]) -> dict[str, Any]:
        file_rec, items = self._container.requirement_service.import_file(
            project_id=args["project_id"],
            filename=args["filename"],
            raw_bytes=args["content_text"].encode("utf-8"),
        )
        return {
            "file": file_rec.model_dump(mode="json"),
            "requirements": [item.model_dump(mode="json") for item in items],
        }

    def _handle_render_config(self, args: dict[str, Any]) -> dict[str, Any]:
        bp_raw = args.get("blueprint")
        if bp_raw is None:
            raise ValidationError("nea_render_configuration requires 'blueprint'")
        bp = NetworkBlueprint.model_validate(bp_raw)
        return self._container.config_engine.render_and_version(
            project_id=args["project_id"],
            device_id=args["device_id"],
            blueprint=bp,
            allow_unreconciled=args["allow_unreconciled"],
        ).model_dump(mode="json")

    def _handle_get_config_diff(self, args: dict[str, Any]) -> dict[str, Any]:
        configs = self._container.config_engine.list_configurations(args["project_id"])
        for cfg in configs:
            if cfg.version_id == args["version_id"]:
                return cfg.model_dump(mode="json")
        raise NotFoundError(
            f"Configuration version '{args['version_id']}' not found in '{args['project_id']}'"
        )

    def _handle_get_deployment_status(self, args: dict[str, Any]) -> dict[str, Any]:
        for dep in self._container.deployment_engine.list_deployments(args["project_id"]):
            if dep.id == args["deployment_id"]:
                return dep.model_dump(mode="json")
        raise NotFoundError(
            f"Deployment '{args['deployment_id']}' not found in '{args['project_id']}'"
        )

    def _handle_search_knowledge(self, args: dict[str, Any]) -> dict[str, Any]:
        knowledge_svc = getattr(self._container, "knowledge_service", None)
        if knowledge_svc is not None:
            items = knowledge_svc.list_items(
                skill_id=args["skill_id"],
                vendor=args["vendor"],
                model=args["model"],
                firmware=args["firmware"],
                status=args["status"],
                include_stale=args["include_stale"],
            )
            return {"items": [item.model_dump(mode="json") for item in items]}

        with session_scope(self._container.session_factory) as db:
            stmt = select(KnowledgeItemModel)
            if args["skill_id"]:
                stmt = stmt.where(KnowledgeItemModel.skill_id == args["skill_id"])
            if args["vendor"]:
                stmt = stmt.where(KnowledgeItemModel.vendor == args["vendor"])
            if args["model"]:
                stmt = stmt.where(KnowledgeItemModel.model == args["model"])
            if args["firmware"]:
                stmt = stmt.where(KnowledgeItemModel.firmware == args["firmware"])
            if args["status"]:
                stmt = stmt.where(KnowledgeItemModel.status == args["status"])
            if not args["include_stale"]:
                stmt = stmt.where(KnowledgeItemModel.is_stale.is_(False))
            rows = db.scalars(stmt.order_by(KnowledgeItemModel.created_at.desc())).all()
            return {
                "items": [
                    {
                        "id": row.id,
                        "skill_id": row.skill_id,
                        "vendor": row.vendor,
                        "model": row.model,
                        "firmware": row.firmware,
                        "context": row.context,
                        "content": row.content,
                        "status": row.status,
                        "confidence": row.confidence,
                        "is_stale": row.is_stale,
                        "version": row.version,
                    }
                    for row in rows
                ]
            }

    def _handle_submit_learning_candidate(self, args: dict[str, Any]) -> dict[str, Any]:
        knowledge_svc = getattr(self._container, "knowledge_service", None)
        if knowledge_svc is not None:
            created = knowledge_svc.create_candidate(
                skill_id=args["skill_id"],
                vendor=args["vendor"],
                model=args["model"],
                firmware=args["firmware"],
                context=args["context"],
                content=args["content"],
                confidence=args["confidence"],
                actor="mcp_client",
            )
            return dict(created.model_dump(mode="json"))

        safe_context = self._container.redactor.redact_text(args["context"])
        safe_content = self._container.redactor.redact_text(args["content"])
        skill_id = str(args.get("skill_id") or "generic")
        vendor = str(args.get("vendor") or "generic")
        model = str(args.get("model") or "generic")
        firmware = str(args.get("firmware") or "any")
        item_id = str(uuid.uuid4())
        with session_scope(self._container.session_factory) as db:
            row = KnowledgeItemModel(
                id=item_id,
                skill_id=skill_id,
                vendor=vendor,
                model=model,
                firmware=firmware,
                context=safe_context,
                content=safe_content,
                status="EXPERIMENTAL",
                confidence=args["confidence"],
                is_stale=False,
                version=1,
            )
            db.add(row)
            db.flush()
            return {
                "id": row.id,
                "skill_id": row.skill_id,
                "vendor": row.vendor,
                "model": row.model,
                "firmware": row.firmware,
                "context": row.context,
                "content": row.content,
                "status": row.status,
                "confidence": row.confidence,
                "is_stale": row.is_stale,
                "version": row.version,
            }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint running NEA MCP Server over stdio without writing logs to stdout."""
    _ = argv
    protocol_in: BinaryIO = sys.stdin.buffer
    protocol_out: BinaryIO = sys.stdout.buffer
    orig_stdout: IO[str] = sys.stdout
    # Isolate stdout strictly for JSON-RPC frames; redirect any third-party stdout to stderr.
    sys.stdout = sys.stderr

    settings = load_settings()
    container = AppContainer(settings)
    container.startup()
    try:
        server = NEAMCPServer(container)
        server.serve_streams(protocol_in, protocol_out)
        return 0
    finally:
        sys.stdout = orig_stdout
        container.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())

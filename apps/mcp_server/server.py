"""Official Layer 2 standalone JSON-RPC 2.0 stdio MCP Server for NEA."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from pathlib import Path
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
from database.models.entities import DeviceFactModel
from database.session import session_scope
from documentation.service import DocumentationFormat
from network.deployment.engine import DeploymentExecutionRequest
from network.inventory.field_inventory import FieldDeviceRecord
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


class _ListDevicesArgs(BaseModel):
    project_id: str | None = None
    floor: str | None = None
    vendor: str | None = None
    role: str | None = None


class _UpsertFieldDeviceArgs(BaseModel):
    device: FieldDeviceRecord


class _RunShowArgs(BaseModel):
    commands: list[str] = Field(min_length=1)
    device_name: str | None = None
    com_port: str | None = None
    baudrate: int | None = Field(default=None, ge=300, le=921600)
    vendor: str = "auto"
    username: str | None = None
    vault_key: str | None = None
    prefer_serial: bool = False


class _SshJumpShowArgs(BaseModel):
    target_host: str = Field(min_length=1)
    commands: list[str] = Field(min_length=1)
    parent_device: str | None = None
    com_port: str | None = None
    baudrate: int | None = Field(default=None, ge=300, le=921600)
    target_username: str = "admin"
    target_vault_key: str | None = None
    target_vendor: str = "auto"
    parent_vendor: str = "cisco"


class _TargetDeviceArgs(BaseModel):
    device_name: str | None = None
    com_port: str | None = None
    baudrate: int | None = Field(default=None, ge=300, le=921600)
    vendor: str = "auto"


class _FieldBackupArgs(BaseModel):
    device_name: str = Field(min_length=1)
    kind: str = "manual"


class _ListFieldBackupsArgs(BaseModel):
    device_name: str | None = None


class _DiffConfigsArgs(BaseModel):
    left_text: str | None = None
    right_text: str | None = None
    left_path: str | None = None
    right_path: str | None = None
    label_left: str = "before"
    label_right: str = "after"


class _StageConfigArgs(BaseModel):
    device_name: str = Field(min_length=1)
    commands: list[str] | None = None
    config_file: str | None = None
    current_config: str | None = None
    verify_commands: list[str] | None = None
    description: str = ""
    management_vlan: int | None = None


class _ApplyStagedConfigArgs(BaseModel):
    change_id: str = Field(min_length=1)
    confirm_diff_hash: str = Field(min_length=8)
    approval_id: str | None = None
    approval_token: str | None = None
    confirmed_by_human: bool = False
    enable_safety_timer: bool = False
    safety_timer_minutes: int = Field(default=10, ge=1, le=120)
    run_backup: bool = True
    save_config: bool = True
    prefer_serial: bool = False


class _StageBatchPlanArgs(BaseModel):
    manifest_path: str = Field(min_length=1)


class _ExecuteBatchPlanArgs(BaseModel):
    plan_id: str = Field(min_length=1)
    confirm_plan_hash: str = Field(min_length=8)
    approval_id: str | None = None
    approval_token: str | None = None
    confirmed_by_human: bool = False
    dry_run: bool = False


class _RollbackOrGuideArgs(BaseModel):
    device_name: str = Field(min_length=1)
    backup_path: str | None = None
    has_oob: bool = False


class _SearchFieldDocsArgs(BaseModel):
    query: str | None = None
    vendor: str | None = None
    topic: str | None = None
    include_notes: bool = True
    limit: int = Field(default=5, ge=1, le=20)


class _SaveFieldNoteArgs(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    vendor: str = Field(min_length=2, max_length=32)
    symptom: str = Field(min_length=3, max_length=2000)
    root_cause: str = Field(min_length=3, max_length=2000)
    fix_commands: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    author: str = "engineer"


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


class _GetVendorDocArgs(BaseModel):
    vendor: str | None = None
    category: str | None = None
    os_family: str | None = None
    query: str | None = None
    limit: int = Field(default=5, ge=1, le=20)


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

    def _assert_mcp_file_path(self, raw_path: str | None, *, field_name: str) -> str | None:
        """Restrict MCP file path arguments strictly to runtime_dir, project_root, or cwd."""
        if raw_path is None:
            return None
        target = Path(raw_path).resolve()
        allowed_roots = (
            self._container.settings.runtime_dir.resolve(),
            self._container.project_root.resolve(),
            Path.cwd().resolve(),
        )
        if not any(target.is_relative_to(root) for root in allowed_roots):
            self._guard.record_invocation(
                tool_name=field_name,
                outcome="denied",
                details={"reason": "path_outside_allowed_roots"},
            )
            raise MCPPolicyError(
                f"MCP path argument '{field_name}' escapes allowed workspace/runtime roots"
            )
        return str(target)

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

        # 2. Inventory & Discovery (project SQLite + personal FieldDeviceInventory)
        self._register(
            name="nea_list_devices",
            description=(
                "List devices in a project (when project_id is provided) or personal field "
                "inventory (.runtime/devices.yaml when project_id is omitted)."
            ),
            args_model=_ListDevicesArgs,
            handler=self._handle_list_devices,
        )
        self._register(
            name="nea_upsert_device",
            description="Add or update personal field device metadata without plaintext passwords.",
            args_model=_UpsertFieldDeviceArgs,
            handler=lambda a: {
                "device": self._container.field_ops.upsert_device(
                    FieldDeviceRecord.model_validate(a["device"])
                ).model_dump(mode="json")
            },
        )
        self._register(
            name="nea_list_com_ports",
            description="List Windows Serial COM ports and flag busy terminal emulator locks.",
            args_model=None,
            handler=lambda _a: {
                "ports": [
                    p.model_dump(mode="json")
                    for p in self._container.field_ops.list_com_ports()
                ]
            },
        )
        self._register(
            name="nea_run_show",
            description=(
                "Execute strictly read-only show/display/get/print commands over SSH or COM."
            ),
            args_model=_RunShowArgs,
            handler=lambda a: {
                "results": [
                    r.model_dump(mode="json")
                    for r in self._container.field_ops.run_show(
                        a["commands"],
                        device_name=a.get("device_name"),
                        com_port=a.get("com_port"),
                        baudrate=a["baudrate"],
                        vendor=a["vendor"],
                        username=a.get("username"),
                        vault_key=a.get("vault_key"),
                        prefer_serial=a["prefer_serial"],
                    )
                ]
            },
        )
        self._register(
            name="nea_ssh_jump_show",
            description=(
                "Run read-only show commands on a downstream switch by jumping SSH from Core."
            ),
            args_model=_SshJumpShowArgs,
            handler=lambda a: self._container.field_ops.ssh_jump_show(
                target_host=a["target_host"],
                commands=a["commands"],
                parent_device=a.get("parent_device"),
                com_port=a.get("com_port"),
                baudrate=a["baudrate"],
                target_username=a["target_username"],
                target_vault_key=a.get("target_vault_key"),
                target_vendor=a["target_vendor"],
                parent_vendor=a["parent_vendor"],
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_get_running_config",
            description="Retrieve redacted running/exported configuration over SSH or Serial COM.",
            args_model=_TargetDeviceArgs,
            handler=lambda a: {
                "running_config": self._container.field_ops.get_running_config(
                    device_name=a.get("device_name"),
                    com_port=a.get("com_port"),
                    baudrate=a["baudrate"],
                    vendor=a["vendor"],
                )
            },
        )
        self._register(
            name="nea_triage_device",
            description=(
                "Run L1-L4 show diagnostics, detect anomalies/neighbors, and save redacted triage."
            ),
            args_model=_TargetDeviceArgs,
            handler=lambda a: self._container.field_ops.triage_device(
                device_name=a.get("device_name"),
                com_port=a.get("com_port"),
                baudrate=a["baudrate"],
                vendor=a["vendor"],
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_backup_config",
            description="Capture and store redacted running-config backup with SHA-256.",
            args_model=_FieldBackupArgs,
            handler=lambda a: self._container.field_ops.backup_config(
                a["device_name"], kind=a["kind"]
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_list_backups",
            description="List saved field backups sorted newest first.",
            args_model=_ListFieldBackupsArgs,
            handler=lambda a: {
                "backups": [
                    b.model_dump(mode="json")
                    for b in self._container.field_ops.list_backups(a.get("device_name"))
                ]
            },
        )
        self._register(
            name="nea_diff_configs",
            description="Compute redacted unified diff and SHA-256 hash between two configs.",
            args_model=_DiffConfigsArgs,
            handler=lambda a: self._container.field_ops.diff_configs(
                left_text=a.get("left_text"),
                right_text=a.get("right_text"),
                left_path=self._assert_mcp_file_path(a.get("left_path"), field_name="left_path"),
                right_path=self._assert_mcp_file_path(
                    a.get("right_path"), field_name="right_path"
                ),
                label_left=a["label_left"],
                label_right=a["label_right"],
            ),
        )
        self._register(
            name="nea_stage_config",
            description=(
                "Validate syntax, compute diff_hash, and run AntiLockoutAnalyzer on CLI lines."
            ),
            args_model=_StageConfigArgs,
            handler=lambda a: self._container.field_ops.stage_config(
                a["device_name"],
                commands=a.get("commands"),
                config_file=self._assert_mcp_file_path(
                    a.get("config_file"), field_name="config_file"
                ),
                current_config=a.get("current_config"),
                verify_commands=a.get("verify_commands"),
                description=a["description"],
                management_vlan=a.get("management_vlan"),
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_apply_staged_config",
            description=(
                "Apply staged CLI commands after out-of-band single-use expiring approval_id + "
                "approval_token confirmation (from 'nea approve') and mandatory auto-backup."
            ),
            args_model=_ApplyStagedConfigArgs,
            handler=self._handle_apply_staged_config,
        )
        self._register(
            name="nea_stage_batch_plan",
            description="Stage a multi-floor YAML deployment manifest in topological DAG order.",
            args_model=_StageBatchPlanArgs,
            handler=lambda a: self._container.field_ops.stage_batch_plan(
                self._assert_mcp_file_path(a["manifest_path"], field_name="manifest_path") or ""
            ).model_dump(mode="json"),
        )
        self._register(
            name="nea_execute_batch_plan",
            description=(
                "Execute a staged multi-floor plan in DAG order (read-only when dry_run=true; "
                "live execution requires out-of-band approval_id + approval_token from "
                "'nea approve')."
            ),
            args_model=_ExecuteBatchPlanArgs,
            handler=self._handle_execute_batch_plan,
        )
        self._register(
            name="nea_rollback_or_guide",
            description="Return latest backup SHA-256 and safe vendor rollback guidance.",
            args_model=_RollbackOrGuideArgs,
            handler=lambda a: self._container.field_ops.rollback_or_guide(
                a["device_name"],
                backup_path=a.get("backup_path"),
                has_oob=a["has_oob"],
            ).model_dump(mode="json"),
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
        self._register(
            name="nea_export_report",
            description="Alias for exporting redacted project handover documentation.",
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
        self._register(
            name="nea_list_vendor_docs",
            description=(
                "List all 10 official vendor CLI reference packs (Wave 1 active and Wave 2 "
                "reference-only)."
            ),
            args_model=None,
            handler=lambda _: {
                "vendors": [
                    v.model_dump(mode="json") for v in self._container.vendor_docs.list_vendors()
                ]
            },
        )
        self._register(
            name="nea_get_vendor_config_reference",
            description=(
                "Retrieve sanitized official vendor CLI configuration templates, commit/rollback "
                "rules, and verification commands by vendor/category/query."
            ),
            args_model=_GetVendorDocArgs,
            handler=self._handle_get_vendor_config_reference,
        )
        self._register(
            name="nea_search_vendor_docs",
            description=(
                "Search focused sections across the 11 vendor Markdown handbooks and personal "
                "field notes without flooding context."
            ),
            args_model=_SearchFieldDocsArgs,
            handler=lambda a: {
                "hits": [
                    h.model_dump(mode="json")
                    for h in self._container.field_docs.search(
                        query=a.get("query"),
                        vendor=a.get("vendor"),
                        topic=a.get("topic"),
                        include_notes=a["include_notes"],
                        limit=a["limit"],
                    )
                ]
            },
        )
        self._register(
            name="nea_save_field_note",
            description=(
                "Save a sanitized personal incident/configuration lesson under references/my-notes."
            ),
            args_model=_SaveFieldNoteArgs,
            handler=lambda a: self._container.field_docs.save_field_note(
                title=a["title"],
                vendor=a["vendor"],
                symptom=a["symptom"],
                root_cause=a["root_cause"],
                fix_commands=a["fix_commands"],
                tags=a["tags"],
                author=a["author"],
                knowledge_service=self._container.knowledge_service,
            ).model_dump(mode="json"),
        )

    def _handle_list_devices(self, args: dict[str, Any]) -> dict[str, Any]:
        project_id = args.get("project_id")
        if project_id:
            return {
                "devices": [
                    d.model_dump(mode="json")
                    for d in self._container.inventory_service.list_devices(project_id)
                ]
            }
        return {
            "devices": [
                d.model_dump(mode="json")
                for d in self._container.field_ops.list_devices(
                    floor=args.get("floor"),
                    vendor=args.get("vendor"),
                    role=args.get("role"),
                )
            ]
        }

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

    def _handle_apply_staged_config(self, args: dict[str, Any]) -> dict[str, Any]:
        token = args.get("approval_token")
        if isinstance(token, str) and token.strip():
            self._container.redactor.register_secret(token.strip())
        if not args["run_backup"]:
            raise MCPPolicyError(
                "MCP policy forbids run_backup=False on nea_apply_staged_config; "
                "pre-change backup is mandatory."
            )
        return self._container.field_ops.apply_staged_config(
            args["change_id"],
            confirm_diff_hash=args["confirm_diff_hash"],
            approval_id=args.get("approval_id"),
            approval_token=token,
            require_approval_token=True,
            actor="external_mcp_client",
            enable_safety_timer=args["enable_safety_timer"],
            safety_timer_minutes=args["safety_timer_minutes"],
            run_backup=True,
            save_config=args["save_config"],
            prefer_serial=args["prefer_serial"],
        ).model_dump(mode="json")

    def _handle_execute_batch_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        token = args.get("approval_token")
        if isinstance(token, str) and token.strip():
            self._container.redactor.register_secret(token.strip())
        return self._container.field_ops.execute_batch_plan(
            args["plan_id"],
            confirm_plan_hash=args["confirm_plan_hash"],
            approval_id=args.get("approval_id"),
            approval_token=token,
            require_approval_token=not args["dry_run"],
            actor="external_mcp_client",
            dry_run=args["dry_run"],
        ).model_dump(mode="json")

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
        items = self._container.knowledge_service.list_items(
            skill_id=args["skill_id"],
            vendor=args["vendor"],
            model=args["model"],
            firmware=args["firmware"],
            status=args["status"],
            include_stale=args["include_stale"],
        )
        return {"items": [item.model_dump(mode="json") for item in items]}

    def _handle_submit_learning_candidate(self, args: dict[str, Any]) -> dict[str, Any]:
        created = self._container.knowledge_service.create_candidate(
            skill_id=str(args.get("skill_id") or "generic"),
            vendor=str(args.get("vendor") or "generic"),
            model=str(args.get("model") or "generic"),
            firmware=str(args.get("firmware") or "any"),
            context=args["context"],
            content=args["content"],
            confidence=args["confidence"],
            actor="mcp_client",
        )
        return dict(created.model_dump(mode="json"))

    def _handle_get_vendor_config_reference(self, args: dict[str, Any]) -> dict[str, Any]:
        vendor_arg = args.get("vendor")
        hits = self._container.vendor_docs.search_topics(
            vendor=vendor_arg,
            category=args.get("category"),
            os_family=args.get("os_family"),
            query=args.get("query"),
            limit=args["limit"],
        )
        pack_summary: dict[str, Any] | None = None
        if vendor_arg:
            pack = self._container.vendor_docs.get_pack(vendor_arg)
            pack_summary = {
                "vendor": pack.vendor,
                "display_name": pack.display_name,
                "wave": pack.wave,
                "driver_status": pack.driver_status,
                "commit_model": pack.commit_model,
                "save_commands": pack.save_commands,
                "safe_rollback_mechanism": pack.safe_rollback_mechanism,
                "management_lockout_warnings": pack.management_lockout_warnings,
            }
        return {
            "count": len(hits),
            "vendor_summary": pack_summary,
            "hits": [h.model_dump(mode="json") for h in hits],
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

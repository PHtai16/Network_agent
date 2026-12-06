"""FastAPI local runtime server serving NEA Core Engine over /api/v1/*."""

from __future__ import annotations

import asyncio
import base64
import hmac
import threading
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ai.knowledge import (
    KnowledgeItemDTO,
    KnowledgeStatus,
    StaleDetectionResult,
    VendorCorpusIngestReport,
    VendorDocPack,
    VendorDocSearchHit,
    VendorDocSummaryDTO,
)
from ai.model_adapter import (
    ModelProviderConfig,
    ModelProviderType,
)
from ai.native_chat import ChatMessageDTO, ChatTurnResponse
from ai.tool_registry import ProjectContextSnapshot
from apps.api.schemas import (
    AddKnowledgeEvidenceBody,
    AdvanceSkillStageBody,
    ApprovalDecisionBody,
    AuditRecordResponse,
    ChatMessageCreateBody,
    CreateKnowledgeCandidateBody,
    CreateWorkflowRequest,
    DetectStaleKnowledgeBody,
    DeviceRegistrationBody,
    ExportDocumentationBody,
    HealthResponse,
    ImportProjectRequest,
    ImportRequirementBody,
    IngestVendorDocsBody,
    PromoteKnowledgeBody,
    RegisterModelProviderBody,
    ResolveDriftBody,
    SkillDetailResponse,
    SkillSummaryResponse,
    StartSkillRunBody,
    TopologyNodePositionBody,
    TransitionWorkflowRequest,
)
from configs.settings import NEASettings, load_settings
from core.application_services import CreateProjectRequest, ProjectSummaryDTO
from core.application_services.container import AppContainer
from core.approval.service import (
    ApprovalDecisionAction,
    ApprovalRecordDTO,
    CreateApprovalRequest,
)
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    ConflictError,
    NEAError,
    NotFoundError,
    ValidationError,
)
from core.logging import correlation_context
from core.skills.runner import SkillRunDTO
from core.workflow import WorkflowDetailDTO, WorkflowEventDTO, WorkflowTaskDTO
from documentation.reports.generator import NetworkDocumentationReport
from documentation.service import DocumentationExportDTO, DocumentationFormat
from drivers.base.models import DeviceCapabilityProfile
from network.configuration.models import (
    ConfigBackupDTO,
    ConfigRenderRequest,
    RenderedConfigDTO,
)
from network.deployment.engine import DeploymentExecutionRequest, DeploymentResultDTO
from network.inventory.service import DeviceDTO, DeviceRegistrationRequest, DiscoveryState
from network.investigation.engine import HypothesisRecord
from network.planning.models import NetworkBlueprint, NetworkPlanRequest
from network.reconciliation.engine import (
    DriftRecordDTO,
    DriftResolutionStatus,
    ReconciliationReport,
)
from network.recovery.models import (
    ControlledRollbackRequest,
    RecoveryRecordDTO,
    RollbackEligibilityRequest,
    RollbackEligibilityResult,
    SnapshotRequest,
)
from network.requirements.models import (
    ConfirmRequirementRequest,
    ImportedFileContent,
    RequirementAnalysisReport,
    RequirementItemDTO,
)
from network.topology.service import TopologyGraphView, TopologyNodeView
from network.validation.models import ValidationRunDTO, ValidationRunRequest
from transports.serial.connector import SerialPortInfo, detect_windows_com_ports
from transports.session_manager.manager import ManagedSessionInfo


def _paginate(items: list[Any], *, limit: int | None, offset: int) -> list[Any]:
    if offset > 0:
        items = items[offset:]
    if limit is not None:
        return items[:limit]
    return items


_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'",
}


class _SlidingWindowRateLimiter:
    """Thread-safe 60-second sliding-window in-memory rate limiter per client key."""

    def __init__(self, max_per_minute: int) -> None:
        self._limit = max_per_minute
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                retry_after = max(1, int(60 - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0


def _register_exception_handlers(app: FastAPI) -> None:
    status_map: dict[type[NEAError], int] = {
        NotFoundError: 404,
        ConflictError: 409,
        ApprovalInvalidatedError: 409,
        ValidationError: 422,
        ApprovalRequiredError: 403,
        AuthorizationError: 403,
    }

    @app.exception_handler(NEAError)
    async def _nea_error_handler(_request: Request, exc: NEAError) -> JSONResponse:
        status_code = 500
        for err_type, code in status_map.items():
            if isinstance(exc, err_type):
                status_code = code
                break
        return JSONResponse(status_code=status_code, content=exc.to_dict())


def create_app(
    settings: NEASettings | None = None,
    container: AppContainer | None = None,
) -> FastAPI:
    """Create the FastAPI application wired strictly to ``AppContainer``."""
    resolved_settings = settings or load_settings()
    resolved_container = container or AppContainer(resolved_settings)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        resolved_container.startup()
        try:
            yield
        finally:
            resolved_container.shutdown()

    app = FastAPI(
        title="Network Engineer Agent (NEA) Local API",
        version="0.1.0",
        lifespan=_lifespan,
    )
    app.state.container = resolved_container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8765",
            "http://localhost:8765",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "Authorization", "X-Correlation-Id"],
    )
    _register_exception_handlers(app)
    rate_limiter = _SlidingWindowRateLimiter(resolved_settings.api_rate_limit_per_minute)
    configured_token = (
        resolved_settings.internal_api_token.get_secret_value()
        if resolved_settings.internal_api_token is not None
        else None
    )

    @app.middleware("http")
    async def gateway_security_and_correlation_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        incoming_cid = request.headers.get("X-Correlation-Id", "").strip()
        cid = (
            incoming_cid[:64]
            if incoming_cid and incoming_cid.replace("-", "").replace("_", "").isalnum()
            else uuid.uuid4().hex
        )
        path = request.url.path
        with correlation_context(cid):
            if path.startswith("/api/v1/") and path != "/api/v1/health":
                if configured_token is not None:
                    auth_header = request.headers.get("Authorization", "")
                    prefix = "Bearer "
                    supplied = (
                        auth_header[len(prefix) :].strip()
                        if auth_header.startswith(prefix)
                        else ""
                    )
                    if not hmac.compare_digest(supplied, configured_token):
                        resolved_container.audit_service.record(
                            actor="api_gateway",
                            action="api.auth.denied",
                            resource_type="endpoint",
                            resource_id=path,
                            outcome="denied",
                            details={"method": request.method},
                        )
                        return JSONResponse(
                            status_code=401,
                            content={
                                "error": "UNAUTHORIZED",
                                "message": "Missing or invalid Bearer token",
                            },
                            headers={**_SECURITY_HEADERS, "X-Correlation-Id": cid},
                        )

                client_key = request.client.host if request.client else "local"
                allowed, retry_after = rate_limiter.check(client_key)
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={
                            "error": "RATE_LIMITED",
                            "message": "API rate limit exceeded",
                        },
                        headers={
                            **_SECURITY_HEADERS,
                            "Retry-After": str(retry_after),
                            "X-Correlation-Id": cid,
                        },
                    )

            response = await call_next(request)
            response.headers["X-Correlation-Id"] = cid
            for header_name, header_val in _SECURITY_HEADERS.items():
                response.headers.setdefault(header_name, header_val)
            return response

    @app.get("/api/v1/health", response_model=HealthResponse)
    def get_health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            environment=resolved_container.settings.env,
            database_ready=True,
            registered_skills=len(resolved_container.skill_registry.list_all()),
            recovered_workflows=len(resolved_container.recovered_workflows),
        )

    @app.get("/api/v1/projects", response_model=list[ProjectSummaryDTO])
    def list_projects(
        include_archived: bool = False,
        limit: int | None = Query(default=None, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[ProjectSummaryDTO]:
        items = resolved_container.project_service.list_projects(
            include_archived=include_archived
        )
        return _paginate(items, limit=limit, offset=offset)

    @app.post("/api/v1/projects", response_model=ProjectSummaryDTO, status_code=201)
    def create_project(payload: CreateProjectRequest) -> ProjectSummaryDTO:
        return resolved_container.project_service.create_project(payload)

    @app.get("/api/v1/projects/{project_id}", response_model=ProjectSummaryDTO)
    def get_project(project_id: str) -> ProjectSummaryDTO:
        return resolved_container.project_service.get_project(project_id)

    @app.post("/api/v1/projects/{project_id}/archive", response_model=ProjectSummaryDTO)
    def archive_project(project_id: str) -> ProjectSummaryDTO:
        return resolved_container.project_service.archive_project(project_id)

    @app.post("/api/v1/projects/{project_id}/unarchive", response_model=ProjectSummaryDTO)
    def unarchive_project(project_id: str) -> ProjectSummaryDTO:
        return resolved_container.project_service.unarchive_project(project_id)

    @app.get("/api/v1/projects/{project_id}/export")
    def export_project(project_id: str) -> dict[str, Any]:
        return resolved_container.project_service.export_project_bundle(project_id)

    @app.post("/api/v1/projects/import", response_model=ProjectSummaryDTO, status_code=201)
    def import_project(payload: ImportProjectRequest) -> ProjectSummaryDTO:
        return resolved_container.project_service.import_project_bundle(
            payload.bundle,
            name_override=payload.name_override,
        )

    @app.get(
        "/api/v1/projects/{project_id}/workflows",
        response_model=list[WorkflowDetailDTO],
    )
    def list_project_workflows(
        project_id: str,
        limit: int | None = Query(default=None, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[WorkflowDetailDTO]:
        items = resolved_container.workflow_service.list_project_workflows(project_id)
        return _paginate(items, limit=limit, offset=offset)

    @app.post(
        "/api/v1/projects/{project_id}/workflows",
        response_model=WorkflowDetailDTO,
        status_code=201,
    )
    def create_workflow(
        project_id: str,
        payload: CreateWorkflowRequest,
    ) -> WorkflowDetailDTO:
        return resolved_container.workflow_service.create_workflow(
            project_id=project_id,
            workflow_type=payload.workflow_type,
            current_stage=payload.current_stage,
            checkpoint=payload.checkpoint,
        )

    @app.get("/api/v1/workflows/{workflow_id}", response_model=WorkflowDetailDTO)
    def get_workflow(workflow_id: str) -> WorkflowDetailDTO:
        return resolved_container.workflow_service.get_workflow(workflow_id)

    @app.post(
        "/api/v1/workflows/{workflow_id}/transition",
        response_model=WorkflowDetailDTO,
    )
    def transition_workflow(
        workflow_id: str,
        payload: TransitionWorkflowRequest,
    ) -> WorkflowDetailDTO:
        return resolved_container.workflow_service.transition_workflow(
            workflow_id=workflow_id,
            target_status=payload.target_status,
            current_stage=payload.current_stage,
            checkpoint_patch=payload.checkpoint_patch,
            reason=payload.reason,
        )

    @app.get("/api/v1/workflows/{workflow_id}/events", response_model=list[WorkflowEventDTO])
    def list_workflow_events(workflow_id: str) -> list[WorkflowEventDTO]:
        return resolved_container.workflow_service.list_events(workflow_id)

    @app.get("/api/v1/workflows/{workflow_id}/tasks", response_model=list[WorkflowTaskDTO])
    def list_workflow_tasks(workflow_id: str) -> list[WorkflowTaskDTO]:
        return resolved_container.workflow_service.list_tasks(workflow_id)

    @app.get("/api/v1/skills", response_model=list[SkillSummaryResponse])
    def list_skills() -> list[SkillSummaryResponse]:
        return [
            SkillSummaryResponse(
                id=skill.id,
                version=skill.version,
                name=skill.name,
                display_name=skill.display_name,
                category=skill.category,
                default_mode=skill.permission_level.default_mode,
                allow_configuration_changes=skill.permission_level.allow_configuration_changes,
                max_approval_tier=skill.permission_level.max_approval_tier.value,
                workflow_definition=skill.workflow_definition,
                wave_1_vendors=skill.supported_device_matrix.wave_1,
                wave_2_vendors=skill.supported_device_matrix.wave_2,
            )
            for skill in resolved_container.skill_registry.list_all()
        ]

    @app.get("/api/v1/skills/{skill_id}", response_model=SkillDetailResponse)
    def get_skill_detail(skill_id: str) -> SkillDetailResponse:
        skill = resolved_container.skill_registry.get(skill_id)
        stages = list(resolved_container.skill_runner.get_stages_for_skill(skill.id))
        return SkillDetailResponse(
            id=skill.id,
            version=skill.version,
            name=skill.name,
            display_name=skill.display_name,
            category=skill.category,
            required_inputs=skill.required_inputs,
            optional_inputs=skill.optional_inputs,
            preconditions=skill.preconditions,
            capabilities=skill.capabilities,
            allowed_tools=skill.allowed_tools,
            permission_level=skill.permission_level.model_dump(mode="json"),
            workflow_definition=skill.workflow_definition,
            stages=stages,
            approval_gates=[g.model_dump(mode="json") for g in skill.approval_gates],
            expected_outputs=skill.expected_outputs,
            supported_device_matrix=skill.supported_device_matrix.model_dump(mode="json"),
            acceptance_tests=skill.acceptance_tests,
        )

    @app.get("/api/v1/projects/{project_id}/audit", response_model=list[AuditRecordResponse])
    def list_project_audit(
        project_id: str,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> list[AuditRecordResponse]:
        resolved_container.project_service.get_project(project_id)
        entries = resolved_container.audit_service.list_by_project(
            project_id, limit=limit + offset
        )
        entries = entries[offset : offset + limit]
        return [
            AuditRecordResponse(
                id=entry.id,
                project_id=entry.project_id,
                correlation_id=entry.correlation_id,
                actor=entry.actor,
                action=entry.action,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                outcome=entry.outcome,
                details=entry.details,
                created_at=entry.created_at,
            )
            for entry in entries
        ]

    @app.get("/api/v1/discovery/serial-ports", response_model=list[SerialPortInfo])
    def list_serial_ports() -> list[SerialPortInfo]:
        return detect_windows_com_ports()

    @app.get("/api/v1/drivers/capabilities", response_model=list[DeviceCapabilityProfile])
    def list_driver_capabilities() -> list[DeviceCapabilityProfile]:
        return resolved_container.capability_registry.list_all()

    @app.get("/api/v1/projects/{project_id}/devices", response_model=list[DeviceDTO])
    def list_project_devices(
        project_id: str,
        limit: int | None = Query(default=None, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[DeviceDTO]:
        items = resolved_container.inventory_service.list_devices(project_id)
        return _paginate(items, limit=limit, offset=offset)

    @app.post(
        "/api/v1/projects/{project_id}/devices",
        response_model=DeviceDTO,
        status_code=201,
    )
    def register_project_device(
        project_id: str,
        payload: DeviceRegistrationBody,
    ) -> DeviceDTO:
        return resolved_container.inventory_service.register_or_update_device(
            project_id,
            DeviceRegistrationRequest(
                hostname=payload.hostname,
                vendor=payload.vendor,
                model=payload.model,
                os_version=payload.os_version,
                management_ip=payload.management_ip,
                role=payload.role,
                discovery_state=DiscoveryState(payload.discovery_state),
            ),
        )

    @app.get(
        "/api/v1/projects/{project_id}/sessions",
        response_model=list[ManagedSessionInfo],
    )
    def list_project_sessions(project_id: str) -> list[ManagedSessionInfo]:
        resolved_container.project_service.get_project(project_id)
        return resolved_container.session_manager.list_sessions(project_id=project_id)

    @app.get(
        "/api/v1/projects/{project_id}/hypotheses",
        response_model=list[HypothesisRecord],
    )
    def list_project_hypotheses(project_id: str) -> list[HypothesisRecord]:
        return resolved_container.investigation_engine.list_hypotheses(project_id)

    @app.post("/api/v1/projects/{project_id}/requirements/import")
    def import_project_requirement(
        project_id: str,
        payload: ImportRequirementBody,
    ) -> dict[str, Any]:
        if payload.content_base64 is not None:
            raw_bytes = base64.b64decode(payload.content_base64)
        elif payload.content_text is not None:
            raw_bytes = payload.content_text.encode("utf-8")
        else:
            raise ValidationError("Either content_text or content_base64 must be supplied")
        file_content, items = resolved_container.requirement_service.import_file(
            project_id=project_id,
            filename=payload.filename,
            raw_bytes=raw_bytes,
        )
        return {
            "file": ImportedFileContent.model_validate(file_content).model_dump(mode="json"),
            "requirements": [item.model_dump(mode="json") for item in items],
        }

    @app.get(
        "/api/v1/projects/{project_id}/requirements",
        response_model=list[RequirementItemDTO],
    )
    def list_project_requirements(project_id: str) -> list[RequirementItemDTO]:
        return resolved_container.requirement_service.list_requirements(project_id)

    @app.get(
        "/api/v1/projects/{project_id}/requirements/analysis",
        response_model=RequirementAnalysisReport,
    )
    def analyze_project_requirements(project_id: str) -> RequirementAnalysisReport:
        return resolved_container.requirement_service.analyze_project_requirements(project_id)

    @app.patch(
        "/api/v1/projects/{project_id}/requirements/{requirement_id}",
        response_model=RequirementItemDTO,
    )
    def confirm_project_requirement(
        project_id: str,
        requirement_id: str,
        payload: ConfirmRequirementRequest,
    ) -> RequirementItemDTO:
        return resolved_container.requirement_service.confirm_or_update_requirement(
            project_id=project_id,
            requirement_id=requirement_id,
            update=payload,
        )

    @app.post(
        "/api/v1/projects/{project_id}/planning/blueprint",
        response_model=NetworkBlueprint,
    )
    def build_project_blueprint(
        project_id: str,
        payload: NetworkPlanRequest,
    ) -> NetworkBlueprint:
        scoped = payload.model_copy(update={"project_id": project_id})
        return resolved_container.planning_service.build_blueprint(scoped)

    @app.get(
        "/api/v1/projects/{project_id}/topology",
        response_model=TopologyGraphView,
    )
    def get_project_topology(
        project_id: str,
        topology_layer: str | None = None,
        state_kind: str | None = None,
    ) -> TopologyGraphView:
        return resolved_container.topology_service.get_graph(
            project_id,
            topology_layer=topology_layer,
            state_kind=state_kind,
        )

    @app.patch(
        "/api/v1/projects/{project_id}/topology/nodes/{node_id}",
        response_model=TopologyNodeView,
    )
    def update_topology_node_position(
        project_id: str,
        node_id: str,
        payload: TopologyNodePositionBody,
    ) -> TopologyNodeView:
        return resolved_container.topology_service.update_node_position(
            project_id=project_id,
            node_id=node_id,
            pos_x=payload.pos_x,
            pos_y=payload.pos_y,
        )

    @app.post(
        "/api/v1/projects/{project_id}/reconciliation/run",
        response_model=ReconciliationReport,
    )
    def run_project_reconciliation(
        project_id: str,
        blueprint: NetworkBlueprint,
    ) -> ReconciliationReport:
        scoped = blueprint.model_copy(update={"project_id": project_id})
        return resolved_container.reconciliation_engine.reconcile(scoped)

    @app.get(
        "/api/v1/projects/{project_id}/reconciliation/drifts",
        response_model=ReconciliationReport,
    )
    def list_project_drifts(project_id: str) -> ReconciliationReport:
        return resolved_container.reconciliation_engine.list_drifts(project_id)

    @app.patch(
        "/api/v1/projects/{project_id}/reconciliation/drifts/{drift_id}",
        response_model=DriftRecordDTO,
    )
    def resolve_project_drift(
        project_id: str,
        drift_id: str,
        payload: ResolveDriftBody,
    ) -> DriftRecordDTO:
        return resolved_container.reconciliation_engine.resolve_drift(
            project_id=project_id,
            drift_id=drift_id,
            resolution_status=DriftResolutionStatus(payload.resolution_status),
        )

    @app.post(
        "/api/v1/projects/{project_id}/configurations/render",
        response_model=RenderedConfigDTO,
    )
    def render_project_configuration(
        project_id: str,
        payload: ConfigRenderRequest,
    ) -> RenderedConfigDTO:
        scoped_bp = payload.blueprint.model_copy(update={"project_id": project_id})
        return resolved_container.config_engine.render_and_version(
            project_id=project_id,
            device_id=payload.device_id,
            blueprint=scoped_bp,
            current_config=payload.current_config,
            allow_unreconciled=payload.allow_unreconciled,
        )

    @app.get(
        "/api/v1/projects/{project_id}/configurations",
        response_model=list[RenderedConfigDTO],
    )
    def list_project_configurations(project_id: str) -> list[RenderedConfigDTO]:
        return resolved_container.config_engine.list_configurations(project_id)

    @app.get(
        "/api/v1/projects/{project_id}/configurations/backups",
        response_model=list[ConfigBackupDTO],
    )
    def list_project_backups(project_id: str) -> list[ConfigBackupDTO]:
        return resolved_container.config_engine.list_backups(project_id)

    @app.get(
        "/api/v1/projects/{project_id}/approvals",
        response_model=list[ApprovalRecordDTO],
    )
    def list_project_approvals(project_id: str) -> list[ApprovalRecordDTO]:
        return resolved_container.approval_service.list_approvals(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/approvals",
        response_model=ApprovalRecordDTO,
        status_code=201,
    )
    def create_project_approval(
        project_id: str,
        payload: CreateApprovalRequest,
    ) -> ApprovalRecordDTO:
        return resolved_container.approval_service.request_approval(project_id, payload)

    @app.post(
        "/api/v1/projects/{project_id}/approvals/{approval_id}/decide",
        response_model=ApprovalRecordDTO,
    )
    def decide_project_approval(
        project_id: str,
        approval_id: str,
        payload: ApprovalDecisionBody,
    ) -> ApprovalRecordDTO:
        return resolved_container.approval_service.decide(
            project_id=project_id,
            approval_id=approval_id,
            action=ApprovalDecisionAction(payload.action),
            actor=payload.actor,
            expected_diff_hash=payload.expected_diff_hash,
            reason=payload.reason,
        )

    @app.get(
        "/api/v1/projects/{project_id}/deployments",
        response_model=list[DeploymentResultDTO],
    )
    def list_project_deployments(project_id: str) -> list[DeploymentResultDTO]:
        return resolved_container.deployment_engine.list_deployments(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/deployments",
        response_model=DeploymentResultDTO,
        status_code=201,
    )
    def execute_project_deployment(
        project_id: str,
        payload: DeploymentExecutionRequest,
    ) -> DeploymentResultDTO:
        if payload.project_id != project_id:
            raise ValidationError(
                f"Path project_id '{project_id}' does not match payload '{payload.project_id}'"
            )
        return resolved_container.deployment_engine.execute_deployment(payload)

    @app.post(
        "/api/v1/projects/{project_id}/skills/{skill_id}/runs",
        response_model=SkillRunDTO,
        status_code=201,
    )
    def start_skill_run(
        project_id: str,
        skill_id: str,
        payload: StartSkillRunBody,
    ) -> SkillRunDTO:
        return resolved_container.skill_runner.start_skill_run(
            project_id=project_id,
            skill_id=skill_id,
            inputs=payload.inputs,
        )

    @app.get(
        "/api/v1/projects/{project_id}/skill-runs",
        response_model=list[SkillRunDTO],
    )
    def list_skill_runs(project_id: str) -> list[SkillRunDTO]:
        return resolved_container.skill_runner.list_runs(project_id)

    @app.get(
        "/api/v1/projects/{project_id}/skill-runs/{skill_run_id}",
        response_model=SkillRunDTO,
    )
    def get_skill_run(project_id: str, skill_run_id: str) -> SkillRunDTO:
        run = resolved_container.skill_runner.get_run(skill_run_id)
        if run.project_id != project_id:
            raise NotFoundError(
                f"SkillRun '{skill_run_id}' not found in project '{project_id}'"
            )
        return run

    @app.post(
        "/api/v1/projects/{project_id}/skill-runs/{skill_run_id}/advance",
        response_model=SkillRunDTO,
    )
    def advance_skill_run(
        project_id: str,
        skill_run_id: str,
        payload: AdvanceSkillStageBody,
    ) -> SkillRunDTO:
        run = resolved_container.skill_runner.get_run(skill_run_id)
        if run.project_id != project_id:
            raise NotFoundError(
                f"SkillRun '{skill_run_id}' not found in project '{project_id}'"
            )
        return resolved_container.skill_runner.advance_stage(
            skill_run_id=skill_run_id,
            stage_name=payload.stage_name,
            stage_outputs=payload.stage_outputs,
            workflow_status=payload.workflow_status,
        )

    @app.get(
        "/api/v1/projects/{project_id}/validations",
        response_model=list[ValidationRunDTO],
    )
    def list_project_validations(project_id: str) -> list[ValidationRunDTO]:
        return resolved_container.validation_engine.list_runs(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/validations/run",
        response_model=ValidationRunDTO,
        status_code=201,
    )
    def run_project_validation(
        project_id: str,
        payload: ValidationRunRequest,
    ) -> ValidationRunDTO:
        if payload.project_id != project_id:
            raise ValidationError(
                f"Path project_id '{project_id}' does not match payload '{payload.project_id}'"
            )
        return resolved_container.validation_engine.run_validation(payload)

    @app.get(
        "/api/v1/projects/{project_id}/recovery/history",
        response_model=list[RecoveryRecordDTO],
    )
    def list_recovery_history(project_id: str) -> list[RecoveryRecordDTO]:
        return resolved_container.recovery_manager.list_history(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/recovery/eligibility",
        response_model=RollbackEligibilityResult,
    )
    def check_rollback_eligibility(
        project_id: str,
        payload: RollbackEligibilityRequest,
    ) -> RollbackEligibilityResult:
        if payload.project_id != project_id:
            raise ValidationError(
                f"Path project_id '{project_id}' does not match payload '{payload.project_id}'"
            )
        return resolved_container.recovery_manager.check_rollback_eligibility(payload)

    @app.post(
        "/api/v1/projects/{project_id}/recovery/rollback",
        response_model=RecoveryRecordDTO,
    )
    def execute_controlled_rollback(
        project_id: str,
        payload: ControlledRollbackRequest,
    ) -> RecoveryRecordDTO:
        if payload.project_id != project_id:
            raise ValidationError(
                f"Path project_id '{project_id}' does not match payload '{payload.project_id}'"
            )
        return resolved_container.recovery_manager.execute_controlled_rollback(payload)

    @app.post(
        "/api/v1/projects/{project_id}/recovery/snapshots",
        response_model=ConfigBackupDTO,
        status_code=201,
    )
    def create_recovery_snapshot(
        project_id: str,
        payload: SnapshotRequest,
    ) -> ConfigBackupDTO:
        if payload.project_id != project_id:
            raise ValidationError(
                f"Path project_id '{project_id}' does not match payload '{payload.project_id}'"
            )
        return resolved_container.recovery_manager.create_snapshot(payload)

    @app.get(
        "/api/v1/projects/{project_id}/documentation/preview",
        response_model=NetworkDocumentationReport,
    )
    def preview_project_documentation(project_id: str) -> NetworkDocumentationReport:
        return resolved_container.documentation_service.preview_report(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/documentation/export",
        response_model=DocumentationExportDTO,
        status_code=201,
    )
    def export_project_documentation(
        project_id: str,
        payload: ExportDocumentationBody,
    ) -> DocumentationExportDTO:
        return resolved_container.documentation_service.export_document(
            project_id=project_id,
            export_format=DocumentationFormat(payload.format),
        )

    @app.get(
        "/api/v1/projects/{project_id}/documentation/exports",
        response_model=list[DocumentationExportDTO],
    )
    def list_project_documentation_exports(project_id: str) -> list[DocumentationExportDTO]:
        return resolved_container.documentation_service.list_exports(project_id)

    @app.get("/api/v1/projects/{project_id}/documentation/exports/{export_id}/download")
    def download_project_documentation_export(project_id: str, export_id: str) -> FileResponse:
        file_path = resolved_container.documentation_service.resolve_download_path(
            project_id=project_id, export_id=export_id
        )
        return FileResponse(path=file_path, filename=file_path.name)

    @app.get("/api/v1/ai/providers", response_model=list[ModelProviderConfig])
    def list_ai_providers() -> list[ModelProviderConfig]:
        return resolved_container.model_adapter_registry.list_providers()

    @app.post(
        "/api/v1/ai/providers",
        response_model=ModelProviderConfig,
        status_code=201,
    )
    def register_ai_provider(payload: RegisterModelProviderBody) -> ModelProviderConfig:
        cfg = ModelProviderConfig(
            id=payload.id,
            name=payload.name,
            provider_type=ModelProviderType(payload.provider_type),
            base_url=payload.base_url,
            model_name=payload.model_name,
            api_key_vault_key=payload.api_key_vault_key,
            timeout_seconds=payload.timeout_seconds,
            max_retries=payload.max_retries,
            enabled=payload.enabled,
        )
        return resolved_container.model_adapter_registry.register_provider(
            cfg, set_default=payload.set_default
        )

    @app.get(
        "/api/v1/projects/{project_id}/context",
        response_model=ProjectContextSnapshot,
    )
    def get_project_ai_context(project_id: str) -> ProjectContextSnapshot:
        return resolved_container.project_context_manager.build_context(project_id)

    @app.get(
        "/api/v1/projects/{project_id}/chat/messages",
        response_model=list[ChatMessageDTO],
    )
    def list_project_chat_messages(project_id: str) -> list[ChatMessageDTO]:
        return resolved_container.native_chat_service.list_messages(project_id)

    @app.post(
        "/api/v1/projects/{project_id}/chat/messages",
        response_model=ChatTurnResponse,
        status_code=201,
    )
    def send_project_chat_message(
        project_id: str,
        payload: ChatMessageCreateBody,
    ) -> ChatTurnResponse:
        return resolved_container.native_chat_service.send_message(
            project_id=project_id,
            content=payload.content,
            provider_id=payload.provider_id,
            actor=payload.actor,
        )

    @app.get("/api/v1/knowledge", response_model=list[KnowledgeItemDTO])
    def list_knowledge_items(
        skill_id: str | None = None,
        vendor: str | None = None,
        model: str | None = None,
        firmware: str | None = None,
        status: str | None = None,
        include_stale: bool = False,
        query: str | None = None,
    ) -> list[KnowledgeItemDTO]:
        return resolved_container.knowledge_service.list_items(
            skill_id=skill_id,
            vendor=vendor,
            model=model,
            firmware=firmware,
            status=status,
            include_stale=include_stale,
            query=query,
        )

    @app.post(
        "/api/v1/knowledge",
        response_model=KnowledgeItemDTO,
        status_code=201,
    )
    def create_knowledge_candidate(
        payload: CreateKnowledgeCandidateBody,
    ) -> KnowledgeItemDTO:
        return resolved_container.knowledge_service.create_candidate(
            skill_id=payload.skill_id,
            vendor=payload.vendor,
            model=payload.model,
            firmware=payload.firmware,
            context=payload.context,
            content=payload.content,
            confidence=payload.confidence,
            actor=payload.actor,
            strip_project_identifiers=payload.strip_project_identifiers,
        )

    @app.get("/api/v1/knowledge/retrieve", response_model=list[KnowledgeItemDTO])
    def retrieve_verified_knowledge(
        skill_id: str | None = None,
        vendor: str | None = None,
        model: str | None = None,
        firmware: str | None = None,
        limit: int = Query(default=10, ge=1, le=100),
    ) -> list[KnowledgeItemDTO]:
        return resolved_container.knowledge_service.retrieve_verified(
            skill_id=skill_id,
            vendor=vendor,
            model=model,
            firmware=firmware,
            limit=limit,
        )

    @app.post("/api/v1/knowledge/detect-stale", response_model=StaleDetectionResult)
    def detect_stale_knowledge(
        payload: DetectStaleKnowledgeBody,
    ) -> StaleDetectionResult:
        return resolved_container.knowledge_service.detect_stale(
            vendor=payload.vendor,
            model=payload.model,
            current_firmware=payload.current_firmware,
            skill_id=payload.skill_id,
            active_skill_version=payload.active_skill_version,
        )

    @app.get("/api/v1/knowledge/{item_id}", response_model=KnowledgeItemDTO)
    def get_knowledge_item(item_id: str) -> KnowledgeItemDTO:
        return resolved_container.knowledge_service.get_item(item_id)

    @app.post(
        "/api/v1/knowledge/{item_id}/evidence",
        response_model=KnowledgeItemDTO,
        status_code=201,
    )
    def add_knowledge_evidence(
        item_id: str,
        payload: AddKnowledgeEvidenceBody,
    ) -> KnowledgeItemDTO:
        return resolved_container.knowledge_service.add_evidence(
            item_id=item_id,
            source_type=payload.source_type,
            evidence_summary=payload.evidence_summary,
            passed_regression=payload.passed_regression,
            actor=payload.actor,
            strip_project_identifiers=payload.strip_project_identifiers,
        )

    @app.post(
        "/api/v1/knowledge/{item_id}/promote",
        response_model=KnowledgeItemDTO,
    )
    def promote_knowledge_item(
        item_id: str,
        payload: PromoteKnowledgeBody,
    ) -> KnowledgeItemDTO:
        return resolved_container.knowledge_service.promote(
            item_id=item_id,
            target_status=KnowledgeStatus(payload.target_status),
            reviewer=payload.reviewer,
            reason=payload.reason,
        )

    @app.get("/api/v1/vendor-docs", response_model=list[VendorDocSummaryDTO])
    def list_vendor_docs() -> list[VendorDocSummaryDTO]:
        return resolved_container.vendor_docs.list_vendors()

    @app.get("/api/v1/vendor-docs/search", response_model=list[VendorDocSearchHit])
    def search_vendor_docs(
        vendor: str | None = None,
        category: str | None = None,
        os_family: str | None = None,
        query: str | None = None,
        skill_id: str | None = None,
        limit: int = Query(default=10, ge=1, le=50),
    ) -> list[VendorDocSearchHit]:
        return resolved_container.vendor_docs.search_topics(
            vendor=vendor,
            category=category,
            os_family=os_family,
            query=query,
            skill_id=skill_id,
            limit=limit,
        )

    @app.post("/api/v1/vendor-docs/ingest", response_model=VendorCorpusIngestReport)
    def ingest_vendor_docs(
        payload: IngestVendorDocsBody,
    ) -> VendorCorpusIngestReport:
        return resolved_container.seed_vendor_docs(
            vendors=payload.vendors,
            actor=payload.actor,
        )

    @app.get("/api/v1/vendor-docs/{vendor}", response_model=VendorDocPack)
    def get_vendor_doc(vendor: str) -> VendorDocPack:
        return resolved_container.vendor_docs.get_pack(vendor)

    @app.websocket("/api/v1/ws/events")
    async def stream_live_events(
        websocket: WebSocket,
        project_id: str | None = None,
        workflow_id: str | None = None,
        severity: str | None = None,
        token: str | None = None,
        replay: bool = True,
    ) -> None:
        if configured_token is not None:
            auth_header = websocket.headers.get("Authorization", "")
            bearer = (
                auth_header[7:].strip()
                if auth_header.startswith("Bearer ")
                else (token or "")
            )
            if not hmac.compare_digest(bearer, configured_token):
                await websocket.close(code=1008)
                return

        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue = resolved_container.event_bus.subscribe(loop=loop)
        try:
            if replay:
                for evt in resolved_container.event_bus.recent_events(
                    project_id=project_id, limit=50
                ):
                    if workflow_id and evt.workflow_id != workflow_id:
                        continue
                    if severity and evt.severity.value != severity:
                        continue
                    await websocket.send_json(evt.model_dump(mode="json"))
            while True:
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=0.25)
                except TimeoutError:
                    if websocket.client_state.name != "CONNECTED":
                        break
                    continue
                if project_id and evt.project_id != project_id:
                    continue
                if workflow_id and evt.workflow_id != workflow_id:
                    continue
                if severity and evt.severity.value != severity:
                    continue
                await websocket.send_json(evt.model_dump(mode="json"))
        except WebSocketDisconnect:
            pass
        finally:
            resolved_container.event_bus.unsubscribe(queue)

    dist_dir: Path = resolved_container.project_root / "apps" / "desktop" / "dist"
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="nea-assets")

    index_file = dist_dir / "index.html"
    if index_file.is_file():

        @app.get("/", include_in_schema=False)
        def serve_spa_index() -> FileResponse:
            return FileResponse(index_file)

    return app

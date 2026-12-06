"""Project-bound Native AI Chat Service with offline-resilient fallback."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from ai.knowledge.vendor_docs import VendorDocLoader, detect_vendors_in_text
from ai.model_adapter.models import ModelRequest
from ai.model_adapter.registry import ModelAdapterRegistry, ModelProviderError
from ai.native_chat.router import DeterministicTaskRouter
from ai.tool_registry.context import ProjectContextManager
from ai.tool_registry.registry import AiToolRegistry
from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import NotFoundError, ValidationError
from database.models.entities import ChatMessageModel, ProjectModel
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger(__name__)


class ChatMessageDTO(BaseModel):
    """Persisted Native AI Chat message returned to REST and GUI."""

    id: str
    project_id: str
    role: str
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ChatTurnResponse(BaseModel):
    """Result of sending a user message in Native AI Chat."""

    user_message: ChatMessageDTO
    assistant_message: ChatMessageDTO
    llm_called: bool
    route_kind: str
    provider_status: str


class NativeChatService:
    """Manages project-scoped persistent AI Chat via deterministic router + Model Adapter."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        model_registry: ModelAdapterRegistry,
        context_manager: ProjectContextManager,
        tool_registry: AiToolRegistry,
        deterministic_router: DeterministicTaskRouter,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
        vendor_docs: VendorDocLoader | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._models = model_registry
        self._context = context_manager
        self._tools = tool_registry
        self._router = deterministic_router
        self._redactor = redactor
        self._audit = audit_service
        self._event_bus = event_bus
        self._vendor_docs = vendor_docs

    def list_messages(self, project_id: str, *, limit: int = 200) -> list[ChatMessageDTO]:
        """Return chronological chat history for ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(ChatMessageModel)
                .where(ChatMessageModel.project_id == project_id)
                .order_by(ChatMessageModel.created_at.asc(), ChatMessageModel.id.asc())
                .limit(limit)
            ).all()
            return [self._to_dto(row) for row in rows]

    def send_message(
        self,
        *,
        project_id: str,
        content: str,
        provider_id: str | None = None,
        actor: str = "operator",
    ) -> ChatTurnResponse:
        """Process a user prompt via DeterministicRouter first, else bounded ModelAdapter."""
        cleaned = content.strip()
        if not cleaned:
            raise ValidationError("Chat message content cannot be empty")
        redacted_input = self._redactor.redact_text(cleaned)

        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            user_row = ChatMessageModel(
                id=str(uuid.uuid4()),
                project_id=project_id,
                role="user",
                content=redacted_input,
                metadata_json=json.dumps({"actor": actor}),
            )
            db.add(user_row)
            db.flush()
            user_dto = self._to_dto(user_row)

        routed = self._router.try_route(project_id=project_id, message=redacted_input)
        llm_called = False
        provider_status = "bypassed_deterministic"
        route_kind = routed.route_kind
        assistant_metadata: dict[str, Any] = {
            "llm_called": False,
            "route_kind": route_kind,
            "tool_used": routed.tool_used,
            "data": routed.data,
        }
        assistant_text = routed.reply

        if not routed.handled:
            context_snapshot = self._context.build_context(project_id)
            history = self.list_messages(project_id, limit=20)
            prompt_messages = [
                {
                    "role": m.role if m.role in {"user", "assistant"} else "user",
                    "content": m.content,
                }
                for m in history[-10:]
            ]
            system_prompt = (
                "You are Network Engineer Agent (NEA). Operate strictly within Application "
                "Services and Human Approval L0-L3; never advise bypassing approval.\n"
                f"Project Context (redacted): {context_snapshot.model_dump_json()}"
            )
            if self._vendor_docs is not None:
                mentioned = detect_vendors_in_text(redacted_input)
                if mentioned:
                    excerpt_lines: list[str] = []
                    for vend in mentioned[:2]:
                        hits = self._vendor_docs.search_topics(
                            vendor=vend,
                            query=redacted_input,
                            limit=2,
                        )
                        for hit in hits:
                            excerpt_lines.append(
                                f"[{hit.vendor}:{hit.topic_id} | Driver={hit.driver_status}] "
                                f"{hit.title}: {hit.summary}\n{hit.cli_template.strip()}"
                            )
                    if excerpt_lines:
                        system_prompt += (
                            "\nOfficial Vendor CLI Reference (still gated by L0-L3 approval):\n"
                            + "\n---\n".join(excerpt_lines)
                        )
            try:
                llm_called = True
                model_resp = self._models.generate(
                    ModelRequest(
                        provider_id=provider_id,
                        system_prompt=system_prompt,
                        messages=prompt_messages,
                    )
                )
                assistant_text = self._redactor.redact_text(model_resp.content)
                provider_status = "online"
                route_kind = "llm_provider"
                assistant_metadata = {
                    "llm_called": True,
                    "route_kind": route_kind,
                    "provider_id": model_resp.provider_id,
                    "model_name": model_resp.model_name,
                    "usage": model_resp.usage.model_dump(mode="json"),
                    "attempts": model_resp.attempts,
                    "latency_ms": model_resp.latency_ms,
                }
            except ModelProviderError as exc:
                provider_status = exc.kind.value
                route_kind = "provider_unavailable_fallback"
                assistant_text = (
                    f"AI provider unavailable ({exc.kind.value}): {exc}. "
                    "All deterministic NEA workflows, inventory, topology, config, "
                    "approvals, and skills (`/skill incident-investigation`, "
                    "`/skill network-deployment`) remain fully operational."
                )
                assistant_metadata = {
                    "llm_called": True,
                    "route_kind": route_kind,
                    "provider_status": provider_status,
                    "error_code": exc.code,
                }
                logger.warning(
                    "Native AI Chat fallback active due to provider error",
                    extra={
                        "context": {
                            "project_id": project_id,
                            "provider_status": provider_status,
                            "error_code": exc.code,
                        }
                    },
                )

        safe_metadata = self._redactor.redact_mapping(assistant_metadata)
        safe_assistant_text = self._redactor.redact_text(assistant_text)

        with session_scope(self._session_factory) as db:
            assistant_row = ChatMessageModel(
                id=str(uuid.uuid4()),
                project_id=project_id,
                role="assistant",
                content=safe_assistant_text,
                metadata_json=json.dumps({**safe_metadata, "provider_status": provider_status}),
            )
            db.add(assistant_row)
            db.flush()
            assistant_dto = self._to_dto(assistant_row)

        if self._audit is not None:
            self._audit.record(
                actor=actor,
                action="chat.turn",
                resource_type="project",
                resource_id=project_id,
                outcome="success",
                project_id=project_id,
                details={
                    "llm_called": llm_called,
                    "route_kind": route_kind,
                    "provider_status": provider_status,
                },
            )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    event_type="chat.message",
                    severity=EventSeverity.INFO,
                    payload={
                        "route_kind": route_kind,
                        "llm_called": llm_called,
                        "provider_status": provider_status,
                    },
                )
            )

        return ChatTurnResponse(
            user_message=user_dto,
            assistant_message=assistant_dto,
            llm_called=llm_called,
            route_kind=route_kind,
            provider_status=provider_status,
        )

    @staticmethod
    def _to_dto(row: ChatMessageModel) -> ChatMessageDTO:
        parsed_meta: dict[str, Any] = {}
        try:
            loaded = json.loads(row.metadata_json)
            if isinstance(loaded, dict):
                parsed_meta = loaded
        except ValueError:
            parsed_meta = {}
        return ChatMessageDTO(
            id=row.id,
            project_id=row.project_id,
            role=row.role,
            content=row.content,
            metadata=parsed_meta,
            created_at=row.created_at,
        )

"""Immutable append-only audit log service with automatic secret redaction."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.logging import correlation_id_ctx
from database.models import AuditLogModel
from database.session import session_scope
from security.redaction.redactor import SecretRedactor


class AuditLogEntry(BaseModel):
    """Typed non-sensitive audit log record."""

    id: str
    project_id: str | None = None
    correlation_id: str
    actor: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AuditLogService:
    """Append-only audit service; intentionally provides no update or delete methods."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._redactor = redactor or SecretRedactor()

    def record(
        self,
        *,
        actor: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        project_id: str | None = None,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLogEntry:
        """Append a redacted immutable audit record into ``audit_logs``."""
        safe_details = self._redactor.redact_mapping(details or {})
        entry_id = f"aud_{uuid.uuid4().hex}"
        cid = correlation_id or correlation_id_ctx.get()

        with session_scope(self._session_factory) as session:
            model = AuditLogModel(
                id=entry_id,
                project_id=project_id,
                correlation_id=cid,
                actor=actor,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                details_json=json.dumps(safe_details, ensure_ascii=False),
            )
            session.add(model)
            session.flush()
            session.refresh(model)

        return self._to_entry(model)

    def list_by_project(self, project_id: str, *, limit: int = 100) -> list[AuditLogEntry]:
        """Query immutable audit entries belonging to a project ordered newest first."""
        with session_scope(self._session_factory) as session:
            stmt = (
                select(AuditLogModel)
                .where(AuditLogModel.project_id == project_id)
                .order_by(AuditLogModel.created_at.desc())
                .limit(limit)
            )
            rows = list(session.scalars(stmt).all())
        return [self._to_entry(row) for row in rows]

    def list_by_correlation(self, correlation_id: str) -> list[AuditLogEntry]:
        """Query immutable audit entries matching a correlation ID."""
        with session_scope(self._session_factory) as session:
            stmt = (
                select(AuditLogModel)
                .where(AuditLogModel.correlation_id == correlation_id)
                .order_by(AuditLogModel.created_at.asc())
            )
            rows = list(session.scalars(stmt).all())
        return [self._to_entry(row) for row in rows]

    @staticmethod
    def _to_entry(model: AuditLogModel) -> AuditLogEntry:
        parsed_details: dict[str, Any] = json.loads(model.details_json)
        return AuditLogEntry(
            id=model.id,
            project_id=model.project_id,
            correlation_id=model.correlation_id,
            actor=model.actor,
            action=model.action,
            resource_type=model.resource_type,
            resource_id=model.resource_id,
            outcome=model.outcome,
            details=parsed_details,
            created_at=model.created_at,
        )

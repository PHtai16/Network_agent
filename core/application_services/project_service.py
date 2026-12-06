"""Application service managing isolated Network Projects, bundles, and DB backups."""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from sqlalchemy.orm import Session, sessionmaker

from core.application_services.contracts import CreateProjectRequest, ProjectSummaryDTO
from core.exceptions import ConflictError, DatabaseError, NotFoundError, ValidationError
from database.models import ProjectModel
from database.repositories import ProjectRepository, WorkflowRepository
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.core.project_service")


class ProjectService:
    """Layer 3 service implementing isolated Network Project lifecycle operations."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit_service: AuditLogService,
        redactor: SecretRedactor,
        database_url: str,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit_service
        self._redactor = redactor
        self._database_url = database_url

    def create_project(self, request: CreateProjectRequest) -> ProjectSummaryDTO:
        """Create and persist a new Network Project."""
        cleaned_name = request.name.strip()
        if len(cleaned_name) < 2:
            raise ValidationError("Project name must contain at least 2 non-space characters")

        project_id = f"prj_{uuid.uuid4().hex[:16]}"
        with session_scope(self._session_factory) as session:
            repo = ProjectRepository(session)
            if repo.get_by_name(cleaned_name) is not None:
                raise ConflictError(f"Project named '{cleaned_name}' already exists")

            model = ProjectModel(
                id=project_id,
                name=cleaned_name,
                description=request.description.strip(),
                environment=request.environment,
                status="active",
            )
            repo.add(model)
            session.refresh(model)
            summary = self._to_dto(model)

        self._audit.record(
            project_id=summary.id,
            actor="user",
            action="project.create",
            resource_type="project",
            resource_id=summary.id,
            outcome="success",
            details={"name": summary.name, "environment": summary.environment},
        )
        logger.info("Created project", extra={"context": {"project_id": summary.id}})
        return summary

    def get_project(self, project_id: str) -> ProjectSummaryDTO:
        """Fetch an existing Network Project by ID."""
        with session_scope(self._session_factory) as session:
            repo = ProjectRepository(session)
            model = repo.get_by_id(project_id)
            if model is None:
                raise NotFoundError(f"Project '{project_id}' was not found")
            return self._to_dto(model)

    def list_projects(self, *, include_archived: bool = False) -> list[ProjectSummaryDTO]:
        """List projects visible in the local workspace."""
        with session_scope(self._session_factory) as session:
            repo = ProjectRepository(session)
            rows = repo.list_projects(include_archived=include_archived)
            return [self._to_dto(row) for row in rows]

    def archive_project(self, project_id: str) -> ProjectSummaryDTO:
        """Archive a Network Project without deleting historical records."""
        return self._set_project_status(project_id, target_status="archived")

    def unarchive_project(self, project_id: str) -> ProjectSummaryDTO:
        """Restore an archived Network Project back to active status."""
        return self._set_project_status(project_id, target_status="active")

    def export_project_bundle(self, project_id: str) -> dict[str, Any]:
        """Export a redacted JSON snapshot of a project and its workflows."""
        with session_scope(self._session_factory) as session:
            proj_repo = ProjectRepository(session)
            wf_repo = WorkflowRepository(session)
            project = proj_repo.get_by_id(project_id)
            if project is None:
                raise NotFoundError(f"Project '{project_id}' was not found")

            workflows = wf_repo.list_by_project(project_id)
            workflow_entries: list[dict[str, Any]] = []
            for wf in workflows:
                events = wf_repo.list_events(wf.id)
                workflow_entries.append(
                    {
                        "id": wf.id,
                        "workflow_type": wf.workflow_type,
                        "status": wf.status,
                        "current_stage": wf.current_stage,
                        "checkpoint": json.loads(wf.checkpoint_json),
                        "events": [
                            {
                                "id": ev.id,
                                "event_type": ev.event_type,
                                "severity": ev.severity,
                                "payload": json.loads(ev.payload_json),
                                "created_at": ev.created_at.isoformat(),
                            }
                            for ev in events
                        ],
                    }
                )

            bundle: dict[str, Any] = {
                "schema_version": "1.0",
                "exported_at": datetime.now(UTC).isoformat(),
                "project": self._to_dto(project).model_dump(mode="json"),
                "workflows": workflow_entries,
            }

        safe_bundle = self._redactor.redact_mapping(bundle)
        self._audit.record(
            project_id=project_id,
            actor="user",
            action="project.export",
            resource_type="project",
            resource_id=project_id,
            outcome="success",
            details={"workflow_count": len(workflow_entries)},
        )
        return safe_bundle

    def import_project_bundle(
        self,
        bundle: dict[str, Any],
        *,
        name_override: str | None = None,
    ) -> ProjectSummaryDTO:
        """Import a project bundle into a fresh isolated Project record."""
        project_data = bundle.get("project")
        if not isinstance(project_data, dict):
            raise ValidationError("Project bundle must contain a 'project' mapping")

        raw_name = (name_override or str(project_data.get("name", ""))).strip()
        env_raw = str(project_data.get("environment", "lab"))
        environment: Literal["lab", "production"] = (
            "production" if env_raw == "production" else "lab"
        )
        description = str(project_data.get("description", ""))

        created = self.create_project(
            CreateProjectRequest(
                name=raw_name,
                description=description,
                environment=environment,
            )
        )
        self._audit.record(
            project_id=created.id,
            actor="user",
            action="project.import",
            resource_type="project",
            resource_id=created.id,
            outcome="success",
            details={"source_project_id": project_data.get("id", "unknown")},
        )
        return created

    def backup_database(self, destination: Path) -> Path:
        """Create a consistent hot backup of the SQLite database."""
        db_path = self._resolve_sqlite_file()
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with sqlite3.connect(db_path) as source_conn, sqlite3.connect(destination) as dst_conn:
                source_conn.backup(dst_conn)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to backup SQLite database: {exc}") from exc
        return destination

    def restore_database(self, backup_file: Path) -> None:
        """Restore the SQLite database from an existing validated backup file."""
        if not backup_file.is_file():
            raise NotFoundError(f"Backup file does not exist: {backup_file}")
        db_path = self._resolve_sqlite_file()
        try:
            with sqlite3.connect(backup_file) as src_conn, sqlite3.connect(db_path) as dst_conn:
                integrity = src_conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise ValidationError("Backup database failed integrity_check")
                src_conn.backup(dst_conn)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to restore SQLite database: {exc}") from exc

    def _set_project_status(
        self, project_id: str, *, target_status: Literal["active", "archived"]
    ) -> ProjectSummaryDTO:
        with session_scope(self._session_factory) as session:
            repo = ProjectRepository(session)
            model = repo.get_by_id(project_id)
            if model is None:
                raise NotFoundError(f"Project '{project_id}' was not found")
            model.status = target_status
            session.flush()
            session.refresh(model)
            summary = self._to_dto(model)

        self._audit.record(
            project_id=project_id,
            actor="user",
            action=f"project.{target_status}",
            resource_type="project",
            resource_id=project_id,
            outcome="success",
            details={"status": target_status},
        )
        return summary

    def _resolve_sqlite_file(self) -> Path:
        if not self._database_url.startswith("sqlite:///"):
            raise DatabaseError("Hot file backup is only supported for local SQLite databases")
        raw_path = self._database_url.removeprefix("sqlite:///")
        if not raw_path or raw_path == ":memory:":
            raise DatabaseError("Cannot run file backup against in-memory SQLite database")
        return Path(raw_path)

    @staticmethod
    def _to_dto(model: ProjectModel) -> ProjectSummaryDTO:
        env = cast(Literal["lab", "production"], model.environment)
        status = cast(Literal["active", "archived"], model.status)
        return ProjectSummaryDTO(
            id=model.id,
            name=model.name,
            description=model.description,
            environment=env,
            status=status,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

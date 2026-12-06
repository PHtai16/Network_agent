"""Persistent Requirement Importer & Human Confirmation Application Service."""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import NotFoundError
from database.models.entities import ProjectFileModel, ProjectModel, RequirementModel
from database.session import session_scope
from network.requirements.importer import DocumentImporter
from network.requirements.models import (
    ConfirmationStatus,
    ConfirmRequirementRequest,
    ImportedFileContent,
    ImportedFileRecord,
    RequirementAnalysisReport,
    RequirementItemDTO,
)
from network.requirements.parser import RequirementParser
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger(__name__)


class RequirementService:
    """Coordinates file ingestion, requirement parsing, contradiction analysis, and human review."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        project_files_dir: Path,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._importer = DocumentImporter(project_files_dir, redactor=redactor)
        self._parser = RequirementParser()
        self._audit = audit_service

    def import_file(
        self,
        *,
        project_id: str,
        filename: str,
        raw_bytes: bytes,
    ) -> tuple[ImportedFileContent, list[RequirementItemDTO]]:
        """Import a project file, scrub plaintext secrets, and extract INFERRED requirements."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")

        content = self._importer.import_bytes(
            project_id=project_id,
            filename=filename,
            raw_bytes=raw_bytes,
        )
        candidates = self._parser.parse(content)

        created_items: list[RequirementItemDTO] = []
        file_id = str(uuid.uuid4())
        with session_scope(self._session_factory) as db:
            file_row = ProjectFileModel(
                id=file_id,
                project_id=project_id,
                filename=content.filename,
                file_type=content.file_type,
                storage_path=content.storage_path,
                sha256=content.sha256,
            )
            db.add(file_row)
            db.flush()

            for cand in candidates:
                req_row = RequirementModel(
                    id=str(uuid.uuid4()),
                    project_id=project_id,
                    category=cand.category,
                    title=cand.title,
                    payload_json=json.dumps(cand.payload),
                    confirmation_status=ConfirmationStatus.INFERRED.value,
                    source_file_id=file_id,
                )
                db.add(req_row)
                db.flush()
                created_items.append(self._to_dto(req_row))

        self._record_audit(
            project_id=project_id,
            action="requirement.file_imported",
            resource_id=file_id,
            details={
                "filename": content.filename,
                "file_type": content.file_type,
                "extracted_count": str(len(created_items)),
                "secrets_redacted": str(content.secrets_redacted),
            },
        )
        return content, created_items

    def list_files(self, project_id: str) -> list[ImportedFileRecord]:
        """List imported project files scoped cleanly to ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(ProjectFileModel)
                .where(ProjectFileModel.project_id == project_id)
                .order_by(ProjectFileModel.uploaded_at.desc())
            ).all()
            return [
                ImportedFileRecord(
                    id=r.id,
                    project_id=r.project_id,
                    filename=r.filename,
                    file_type=r.file_type,
                    storage_path=r.storage_path,
                    sha256=r.sha256,
                    uploaded_at=r.uploaded_at,
                )
                for r in rows
            ]

    def list_requirements(self, project_id: str) -> list[RequirementItemDTO]:
        """List all extracted and confirmed requirements for a project."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(RequirementModel)
                .where(RequirementModel.project_id == project_id)
                .order_by(RequirementModel.created_at.asc())
            ).all()
            return [self._to_dto(r) for r in rows]

    def confirm_or_update_requirement(
        self,
        *,
        project_id: str,
        requirement_id: str,
        update: ConfirmRequirementRequest,
    ) -> RequirementItemDTO:
        """Apply human confirmation, rejection, or edited payload to a requirement."""
        with session_scope(self._session_factory) as db:
            row = db.get(RequirementModel, requirement_id)
            if row is None or row.project_id != project_id:
                raise NotFoundError(
                    f"Requirement '{requirement_id}' not found in project '{project_id}'"
                )
            row.confirmation_status = update.confirmation_status.value
            if update.title is not None:
                row.title = update.title
            if update.payload is not None:
                row.payload_json = json.dumps(update.payload)
            db.flush()
            dto = self._to_dto(row)

        self._record_audit(
            project_id=project_id,
            action="requirement.reviewed",
            resource_id=requirement_id,
            details={"confirmation_status": dto.confirmation_status.value},
        )
        return dto

    def analyze_project_requirements(self, project_id: str) -> RequirementAnalysisReport:
        """Compute confirmed vs inferred counts, contradictions, and missing mandatory info."""
        items = self.list_requirements(project_id)
        inferred_count = sum(
            1 for item in items if item.confirmation_status == ConfirmationStatus.INFERRED
        )
        confirmed_count = sum(
            1 for item in items if item.confirmation_status == ConfirmationStatus.CONFIRMED
        )
        rejected_count = sum(
            1 for item in items if item.confirmation_status == ConfirmationStatus.REJECTED
        )
        contradictions = self._parser.detect_contradictions(items)
        missing_info = self._parser.detect_missing_info(items)
        ready = (
            confirmed_count > 0
            and inferred_count == 0
            and not contradictions
            and not missing_info
        )
        return RequirementAnalysisReport(
            project_id=project_id,
            total_requirements=len(items),
            inferred_count=inferred_count,
            confirmed_count=confirmed_count,
            rejected_count=rejected_count,
            contradictions=contradictions,
            missing_info=missing_info,
            ready_for_planning=ready,
        )

    @staticmethod
    def _to_dto(row: RequirementModel) -> RequirementItemDTO:
        return RequirementItemDTO(
            id=row.id,
            project_id=row.project_id,
            category=row.category,
            title=row.title,
            payload=json.loads(row.payload_json),
            confirmation_status=ConfirmationStatus(row.confirmation_status),
            source_file_id=row.source_file_id,
            created_at=row.created_at,
        )

    def _record_audit(
        self,
        *,
        project_id: str,
        action: str,
        resource_id: str,
        details: dict[str, str],
    ) -> None:
        if self._audit is None:
            return
        try:
            self._audit.record(
                actor="requirement_service",
                action=action,
                resource_type="requirement",
                resource_id=resource_id,
                outcome="success",
                project_id=project_id,
                details=details,
            )
        except Exception as exc:
            logger.debug("Skipping requirement audit %s: %s", action, exc)

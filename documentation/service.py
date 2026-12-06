"""Application Service orchestrating 14-section Documentation preview and 7-format exports."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import NotFoundError, ValidationError
from database.models.entities import DocumentationExportModel, ProjectModel
from database.session import session_scope
from documentation.port_mapping.exporter import export_csv, export_xlsx
from documentation.reports.exporters import export_docx, export_pdf
from documentation.reports.generator import (
    ExportRedactionGuard,
    NetworkDocumentationReport,
    ReportGenerator,
)
from documentation.topology.exporter import export_png, export_project_json, export_svg
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor


class DocumentationFormat(StrEnum):
    """Seven official handover export formats required by Phase 10."""

    DOCX = "docx"
    PDF = "pdf"
    XLSX = "xlsx"
    CSV = "csv"
    SVG = "svg"
    PNG = "png"
    JSON = "json"


class DocumentationExportDTO(BaseModel):
    """Persisted metadata for a generated and secret-verified handover artifact."""

    id: str
    project_id: str
    export_format: DocumentationFormat
    file_path: str
    redaction_verified: bool
    created_at: datetime


class DocumentationService:
    """Coordinates 14-section report generation, export redaction, and safe downloads."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        exports_dir: Path,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._exports_dir = exports_dir
        self._guard = ExportRedactionGuard(redactor)
        self._generator = ReportGenerator(session_factory, guard=self._guard)
        self._audit = audit_service
        self._event_bus = event_bus

    def preview_report(self, project_id: str) -> NetworkDocumentationReport:
        """Build 14-section documentation preview directly from live Project SQLite state."""
        return self._generator.generate(project_id)

    def export_document(
        self,
        *,
        project_id: str,
        export_format: DocumentationFormat,
    ) -> DocumentationExportDTO:
        """Generate, redact, verify, and persist an exported handover artifact."""
        report = self._generator.generate(project_id)
        export_id = str(uuid.uuid4())
        target_dir = self._exports_dir / project_id
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"nea_report_{export_id[:8]}.{export_format.value}"

        try:
            match export_format:
                case DocumentationFormat.DOCX:
                    export_docx(report, out_path, guard=self._guard)
                case DocumentationFormat.PDF:
                    export_pdf(report, out_path, guard=self._guard)
                case DocumentationFormat.XLSX:
                    export_xlsx(report, out_path, guard=self._guard)
                case DocumentationFormat.CSV:
                    export_csv(report, out_path, guard=self._guard)
                case DocumentationFormat.SVG:
                    export_svg(report, out_path, guard=self._guard)
                case DocumentationFormat.PNG:
                    export_png(report, out_path, guard=self._guard)
                case DocumentationFormat.JSON:
                    export_project_json(report, out_path, guard=self._guard)
        except Exception:
            if out_path.exists():
                out_path.unlink(missing_ok=True)
            raise

        with session_scope(self._session_factory) as db:
            row = DocumentationExportModel(
                id=export_id,
                project_id=project_id,
                export_format=export_format.value,
                file_path=str(out_path),
                redaction_verified=True,
            )
            db.add(row)
            db.flush()
            dto = self._to_dto(row)

        if self._audit is not None:
            self._audit.record(
                actor="documentation_service",
                action="documentation.exported",
                resource_type="documentation_export",
                resource_id=export_id,
                outcome="success",
                project_id=project_id,
                details={
                    "format": export_format.value,
                    "redaction_verified": "true",
                },
            )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    project_id=project_id,
                    event_type="documentation.exported",
                    severity=EventSeverity.INFO,
                    payload={"export_id": export_id, "format": export_format.value},
                )
            )
        return dto

    def list_exports(self, project_id: str) -> list[DocumentationExportDTO]:
        """List exported handover documents scoped to ``project_id``."""
        with session_scope(self._session_factory) as db:
            if db.get(ProjectModel, project_id) is None:
                raise NotFoundError(f"Project not found: {project_id}")
            rows = db.scalars(
                select(DocumentationExportModel)
                .where(DocumentationExportModel.project_id == project_id)
                .order_by(DocumentationExportModel.created_at.desc())
            ).all()
            return [self._to_dto(r) for r in rows]

    def resolve_download_path(self, *, project_id: str, export_id: str) -> Path:
        """Resolve an export file path strictly confined to ``exports_dir``."""
        with session_scope(self._session_factory) as db:
            row = db.get(DocumentationExportModel, export_id)
            if row is None or row.project_id != project_id:
                raise NotFoundError(
                    f"Documentation export '{export_id}' not found in project '{project_id}'"
                )
            raw_path = Path(row.file_path)

        base_root = self._exports_dir.resolve()
        resolved = raw_path.resolve()
        try:
            resolved.relative_to(base_root)
        except ValueError as exc:
            raise ValidationError("Invalid export storage path outside exports root") from exc
        if not resolved.is_file():
            raise NotFoundError(f"Export file missing on disk: {export_id}")
        return resolved

    @staticmethod
    def _to_dto(row: DocumentationExportModel) -> DocumentationExportDTO:
        return DocumentationExportDTO(
            id=row.id,
            project_id=row.project_id,
            export_format=DocumentationFormat(row.export_format),
            file_path=row.file_path,
            redaction_verified=row.redaction_verified,
            created_at=row.created_at,
        )

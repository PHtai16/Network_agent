"""Pydantic v2 models for NEA Requirement Importer, Parser, and Confirmation flow."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ConfirmationStatus(StrEnum):
    """Strict confirmation states matching SQLite requirement_confirmation_status constraint."""

    INFERRED = "inferred"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ImportedFileContent(BaseModel):
    """Sanitized text and tabular rows extracted from an imported project artifact."""

    filename: str
    file_type: str
    sha256: str
    extracted_text: str = ""
    tabular_rows: list[dict[str, str]] = Field(default_factory=list)
    secrets_redacted: bool = False
    warnings: list[str] = Field(default_factory=list)
    storage_path: str


class ImportedFileRecord(BaseModel):
    """Persistent file record saved in project_files."""

    id: str
    project_id: str
    filename: str
    file_type: str
    storage_path: str
    sha256: str
    uploaded_at: datetime


class RequirementItemDTO(BaseModel):
    """Structured extracted or user-confirmed network requirement."""

    id: str
    project_id: str
    category: str
    title: str
    payload: dict[str, Any]
    confirmation_status: ConfirmationStatus
    source_file_id: str | None = None
    created_at: datetime


class ContradictionItem(BaseModel):
    """Conflicting requirement detected across imported artifacts or lines."""

    code: str
    severity: str = "error"
    message: str
    requirement_ids: list[str] = Field(default_factory=list)


class MissingInfoItem(BaseModel):
    """Mandatory network engineering parameter missing prior to planning."""

    code: str
    category: str
    message: str
    required_for: str


class RequirementAnalysisReport(BaseModel):
    """Summary of requirements, inferred vs confirmed split, contradictions, and gaps."""

    project_id: str
    total_requirements: int
    inferred_count: int
    confirmed_count: int
    rejected_count: int
    contradictions: list[ContradictionItem] = Field(default_factory=list)
    missing_info: list[MissingInfoItem] = Field(default_factory=list)
    ready_for_planning: bool


class ConfirmRequirementRequest(BaseModel):
    """Human review action validating, editing, or rejecting an inferred requirement."""

    confirmation_status: ConfirmationStatus
    title: str | None = Field(default=None, min_length=2, max_length=255)
    payload: dict[str, Any] | None = None

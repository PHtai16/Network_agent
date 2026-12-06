"""Pydantic v2 models for NEA Learning & Knowledge Engine."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class KnowledgeStatus(StrEnum):
    """4-state verification lifecycle preventing unverified knowledge pollution."""

    EXPERIMENTAL = "EXPERIMENTAL"
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    DEPRECATED = "DEPRECATED"


class KnowledgeEvidenceDTO(BaseModel):
    """Evidence linking a learning item to a deployment, incident, or regression check."""

    id: str
    knowledge_item_id: str
    source_type: str
    evidence_summary: str
    passed_regression: bool
    recorded_at: datetime


class KnowledgeItemDTO(BaseModel):
    """Sanitized, indexed operational recipe or device/firmware limitation."""

    id: str
    skill_id: str
    vendor: str
    model: str
    firmware: str
    context: str
    content: str
    status: KnowledgeStatus
    confidence: float = Field(ge=0.0, le=1.0)
    is_stale: bool = False
    version: int = 1
    created_at: datetime
    last_verified_at: datetime | None = None
    evidences: list[KnowledgeEvidenceDTO] = Field(default_factory=list)


class StaleDetectionResult(BaseModel):
    """Summary returned when scanning the Knowledge Base for outdated firmware recipes."""

    scanned_count: int
    marked_stale_ids: list[str] = Field(default_factory=list)
    preserved_history: bool = True

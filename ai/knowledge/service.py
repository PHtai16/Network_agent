"""Learning & Knowledge Service enforcing sanitization, 4-state promotion & stale check."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from ai.knowledge.models import (
    KnowledgeEvidenceDTO,
    KnowledgeItemDTO,
    KnowledgeStatus,
    StaleDetectionResult,
)
from core.event_bus.bus import EventBus, EventSeverity, LiveEvent
from core.exceptions import NotFoundError, ValidationError
from database.models.entities import KnowledgeEvidenceModel, KnowledgeItemModel
from database.session import session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor

logger = logging.getLogger("nea.ai.knowledge")

_NON_HUMAN_ACTORS: frozenset[str] = frozenset(
    {"", "ai", "llm", "auto", "system", "bot", "mcp_client", "native_ai_chat"}
)

_PRIVATE_IP_RE = re.compile(
    r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"
)
_RAW_CREDENTIAL_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:enable\s+(?:secret|password))\s+(?!\[REDACTED\])\S+"),
    re.compile(r"(?i)\b(?:pppoe[_-]?password|snmp[_-]?community|api[_-]?key)\s*[:=]\s*(?!\[REDACTED\])\S+"),
)


class KnowledgeSanitizer:
    """Prevents project-specific secrets or private host tokens from entering shared KB."""

    def __init__(self, redactor: SecretRedactor) -> None:
        self._redactor = redactor

    def sanitize_text(
        self,
        text: str,
        *,
        strip_project_identifiers: bool = False,
        field_name: str = "content",
    ) -> str:
        """Redact secrets and verify zero sensitive patterns survive."""
        cleaned = self._redactor.redact_text(text.strip())
        for pattern in _RAW_CREDENTIAL_MARKERS:
            cleaned = pattern.sub(
                lambda m: f"{m.group(0).rsplit(maxsplit=1)[0]} {REDACTED_TOKEN}",
                cleaned,
            )
        if strip_project_identifiers:
            cleaned = _PRIVATE_IP_RE.sub("<SITE_PRIVATE_IP>", cleaned)
        if self._redactor.contains_registered_secret(cleaned):
            raise ValidationError(
                f"Knowledge ingestion blocked: registered secret leaked into {field_name}"
            )
        return cleaned


class KnowledgeService:
    """Manages knowledge indexing, regression-gated 4-state promotion, and stale detection."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        redactor: SecretRedactor,
        audit_service: AuditLogService | None = None,
        event_bus: EventBus | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._redactor = redactor
        self._sanitizer = KnowledgeSanitizer(redactor)
        self._audit = audit_service
        self._event_bus = event_bus

    def create_candidate(
        self,
        *,
        skill_id: str | None = None,
        vendor: str | None = None,
        model: str | None = None,
        firmware: str | None = None,
        context: str,
        content: str,
        confidence: float = 0.5,
        actor: str = "operator",
        strip_project_identifiers: bool = False,
    ) -> KnowledgeItemDTO:
        """Create a sanitized EXPERIMENTAL knowledge candidate requiring evidence to promote."""
        if not context.strip() or not content.strip():
            raise ValidationError("Knowledge candidate requires non-empty context and content")

        safe_context = self._sanitizer.sanitize_text(
            context,
            strip_project_identifiers=strip_project_identifiers,
            field_name="context",
        )
        safe_content = self._sanitizer.sanitize_text(
            content,
            strip_project_identifiers=strip_project_identifiers,
            field_name="content",
        )
        item_id = str(uuid.uuid4())
        norm_skill = (skill_id or "generic").strip().lower()
        norm_vendor = (vendor or "generic").strip().lower()
        norm_model = (model or "generic").strip()
        norm_fw = (firmware or "any").strip()

        with session_scope(self._session_factory) as db:
            row = KnowledgeItemModel(
                id=item_id,
                skill_id=norm_skill,
                vendor=norm_vendor,
                model=norm_model,
                firmware=norm_fw,
                context=safe_context,
                content=safe_content,
                status=KnowledgeStatus.EXPERIMENTAL.value,
                confidence=confidence,
                is_stale=False,
                version=1,
            )
            db.add(row)
            db.flush()
            dto = self._to_dto(row, evidences=[])

        if self._audit is not None:
            self._audit.record(
                actor=actor,
                action="knowledge.candidate.created",
                resource_type="knowledge_item",
                resource_id=item_id,
                outcome="success",
                details={"skill_id": norm_skill, "vendor": norm_vendor, "status": "EXPERIMENTAL"},
            )
        return dto

    def update_doc_item(
        self,
        *,
        item_id: str,
        context: str,
        content: str,
        model: str | None = None,
        firmware: str | None = None,
        confidence: float = 0.75,
        actor: str = "vendor_doc_loader",
    ) -> KnowledgeItemDTO:
        """Update an existing official-doc KnowledgeItem without altering promotion gates."""
        if not context.strip() or not content.strip():
            raise ValidationError("Vendor doc update requires non-empty context and content")
        safe_context = self._sanitizer.sanitize_text(context, field_name="context")
        safe_content = self._sanitizer.sanitize_text(content, field_name="content")
        if not safe_context.startswith("[DOC:"):
            raise ValidationError("update_doc_item is restricted to [DOC:*] seeded entries")

        with session_scope(self._session_factory) as db:
            row = db.get(KnowledgeItemModel, item_id)
            if row is None:
                raise NotFoundError(f"Knowledge item not found: {item_id}")
            if row.status == KnowledgeStatus.VERIFIED.value:
                raise ValidationError(
                    "Cannot overwrite VERIFIED knowledge item via vendor doc loader"
                )
            row.context = safe_context
            row.content = safe_content
            row.model = (model or "generic").strip()
            row.firmware = (firmware or "any").strip()
            row.confidence = confidence
            row.is_stale = False
            row.version += 1
            db.flush()

        if self._audit is not None:
            self._audit.record(
                actor=actor,
                action="knowledge.vendor_doc.updated",
                resource_type="knowledge_item",
                resource_id=item_id,
                outcome="success",
                details={"context": safe_context},
            )
        return self.get_item(item_id)

    def get_item(self, item_id: str) -> KnowledgeItemDTO:
        """Return one KnowledgeItem with all persisted evidence records."""
        with session_scope(self._session_factory) as db:
            row = db.get(KnowledgeItemModel, item_id)
            if row is None:
                raise NotFoundError(f"Knowledge item not found: {item_id}")
            ev_rows = db.scalars(
                select(KnowledgeEvidenceModel)
                .where(KnowledgeEvidenceModel.knowledge_item_id == item_id)
                .order_by(KnowledgeEvidenceModel.recorded_at.asc())
            ).all()
            return self._to_dto(row, evidences=list(ev_rows))

    def list_items(
        self,
        *,
        skill_id: str | None = None,
        vendor: str | None = None,
        model: str | None = None,
        firmware: str | None = None,
        status: KnowledgeStatus | str | None = None,
        include_stale: bool = False,
        query: str | None = None,
    ) -> list[KnowledgeItemDTO]:
        """Search indexed KnowledgeItems by Skill, vendor, model, firmware, and status."""
        with session_scope(self._session_factory) as db:
            stmt = select(KnowledgeItemModel)
            if skill_id:
                stmt = stmt.where(KnowledgeItemModel.skill_id == skill_id.strip().lower())
            if vendor:
                stmt = stmt.where(KnowledgeItemModel.vendor == vendor.strip().lower())
            if model:
                stmt = stmt.where(KnowledgeItemModel.model == model.strip())
            if firmware:
                stmt = stmt.where(KnowledgeItemModel.firmware == firmware.strip())
            if status:
                target = status.value if isinstance(status, KnowledgeStatus) else str(status)
                stmt = stmt.where(KnowledgeItemModel.status == target.upper())
            if not include_stale:
                stmt = stmt.where(KnowledgeItemModel.is_stale.is_(False))
            rows = db.scalars(stmt.order_by(KnowledgeItemModel.created_at.desc())).all()

            results: list[KnowledgeItemDTO] = []
            q_lower = query.strip().lower() if query else ""
            for row in rows:
                if q_lower and q_lower not in f"{row.context} {row.content}".lower():
                    continue
                ev_rows = db.scalars(
                    select(KnowledgeEvidenceModel)
                    .where(KnowledgeEvidenceModel.knowledge_item_id == row.id)
                    .order_by(KnowledgeEvidenceModel.recorded_at.asc())
                ).all()
                results.append(self._to_dto(row, evidences=list(ev_rows)))
            return results

    def add_evidence(
        self,
        *,
        item_id: str,
        source_type: str,
        evidence_summary: str,
        passed_regression: bool,
        actor: str = "operator",
        strip_project_identifiers: bool = False,
    ) -> KnowledgeItemDTO:
        """Attach sanitized execution/regression evidence to a KnowledgeItem."""
        safe_summary = self._sanitizer.sanitize_text(
            evidence_summary,
            strip_project_identifiers=strip_project_identifiers,
            field_name="evidence_summary",
        )
        ev_id = str(uuid.uuid4())
        with session_scope(self._session_factory) as db:
            row = db.get(KnowledgeItemModel, item_id)
            if row is None:
                raise NotFoundError(f"Knowledge item not found: {item_id}")
            db.add(
                KnowledgeEvidenceModel(
                    id=ev_id,
                    knowledge_item_id=item_id,
                    source_type=source_type.strip(),
                    evidence_summary=safe_summary,
                    passed_regression=passed_regression,
                )
            )
            db.flush()

        if self._audit is not None:
            self._audit.record(
                actor=actor,
                action="knowledge.evidence.added",
                resource_type="knowledge_item",
                resource_id=item_id,
                outcome="success",
                details={"source_type": source_type, "passed_regression": passed_regression},
            )
        return self.get_item(item_id)

    def promote(
        self,
        *,
        item_id: str,
        target_status: KnowledgeStatus,
        reviewer: str,
        reason: str = "",
    ) -> KnowledgeItemDTO:
        """Promote or deprecate KnowledgeItem enforcing regression & human reviewer gates."""
        blocked_reason: str | None = None
        with session_scope(self._session_factory) as db:
            row = db.get(KnowledgeItemModel, item_id)
            if row is None:
                raise NotFoundError(f"Knowledge item not found: {item_id}")
            current = KnowledgeStatus(row.status)
            ev_rows = list(
                db.scalars(
                    select(KnowledgeEvidenceModel)
                    .where(KnowledgeEvidenceModel.knowledge_item_id == item_id)
                    .order_by(KnowledgeEvidenceModel.recorded_at.asc())
                ).all()
            )

            if target_status == KnowledgeStatus.DEPRECATED:
                row.status = KnowledgeStatus.DEPRECATED.value
                row.version += 1
            elif target_status == KnowledgeStatus.OBSERVED:
                if current != KnowledgeStatus.EXPERIMENTAL:
                    blocked_reason = (
                        f"Cannot transition to OBSERVED from '{current.value}'"
                    )
                elif not any(ev.passed_regression for ev in ev_rows):
                    blocked_reason = (
                        "Promotion to OBSERVED requires at least 1 passing evidence"
                    )
                elif ev_rows and not ev_rows[-1].passed_regression:
                    blocked_reason = (
                        "Cannot promote to OBSERVED while latest evidence failed"
                    )
                else:
                    row.status = KnowledgeStatus.OBSERVED.value
                    row.version += 1
            elif target_status == KnowledgeStatus.VERIFIED:
                passing = [ev for ev in ev_rows if ev.passed_regression]
                if reviewer.strip().lower() in _NON_HUMAN_ACTORS:
                    blocked_reason = (
                        "VERIFIED promotion requires an explicit human reviewer actor"
                    )
                elif current != KnowledgeStatus.OBSERVED:
                    blocked_reason = (
                        "Must transition EXPERIMENTAL -> OBSERVED -> VERIFIED "
                        "(direct promotion is forbidden)"
                    )
                elif row.is_stale:
                    blocked_reason = "Stale knowledge cannot be promoted to VERIFIED"
                elif len(passing) < 2:
                    blocked_reason = (
                        "Single-run promotion is blocked; VERIFIED requires at least 2 "
                        "passing regression evidences"
                    )
                elif ev_rows and not ev_rows[-1].passed_regression:
                    blocked_reason = (
                        "Latest evidence is a failure; fix regression and re-verify first"
                    )
                else:
                    row.status = KnowledgeStatus.VERIFIED.value
                    row.last_verified_at = datetime.now(UTC)
                    row.version += 1
            else:
                blocked_reason = f"Unsupported promotion target '{target_status.value}'"

        if blocked_reason is not None:
            if self._audit is not None:
                self._audit.record(
                    actor=reviewer,
                    action="knowledge.promote.denied",
                    resource_type="knowledge_item",
                    resource_id=item_id,
                    outcome="denied",
                    details={"target_status": target_status.value, "reason": blocked_reason},
                )
            raise ValidationError(blocked_reason)

        if self._audit is not None:
            self._audit.record(
                actor=reviewer,
                action="knowledge.promoted",
                resource_type="knowledge_item",
                resource_id=item_id,
                outcome="success",
                details={
                    "target_status": target_status.value,
                    "reason": self._redactor.redact_text(reason),
                },
            )
        if self._event_bus is not None:
            self._event_bus.publish(
                LiveEvent(
                    event_type="knowledge.status_changed",
                    severity=EventSeverity.INFO,
                    payload={"item_id": item_id, "status": target_status.value},
                )
            )
        return self.get_item(item_id)

    def detect_stale(
        self,
        *,
        vendor: str | None = None,
        model: str | None = None,
        current_firmware: str | None = None,
        skill_id: str | None = None,
        active_skill_version: str | None = None,
    ) -> StaleDetectionResult:
        """Mark mismatched firmware/skill knowledge as stale while preserving history."""
        marked: list[str] = []
        scanned = 0
        norm_vendor = vendor.strip().lower() if vendor else None
        norm_model = model.strip() if model else None
        norm_fw = current_firmware.strip() if current_firmware else None
        norm_skill = skill_id.strip().lower() if skill_id else None

        with session_scope(self._session_factory) as db:
            rows = db.scalars(select(KnowledgeItemModel)).all()
            for row in rows:
                scanned += 1
                if row.status not in {
                    KnowledgeStatus.OBSERVED.value,
                    KnowledgeStatus.VERIFIED.value,
                }:
                    continue
                if norm_vendor and row.vendor != norm_vendor:
                    continue
                if norm_model and row.model != norm_model:
                    continue
                if norm_skill and row.skill_id != norm_skill:
                    continue

                firmware_mismatch = (
                    norm_fw is not None
                    and row.firmware not in {"any", ""}
                    and row.firmware != norm_fw
                )
                skill_ver_mismatch = (
                    active_skill_version is not None
                    and f"skill_version:{active_skill_version}" not in row.context
                    and "skill_version:" in row.context
                )
                if firmware_mismatch or skill_ver_mismatch:
                    row.is_stale = True
                    marked.append(row.id)

        if self._audit is not None:
            self._audit.record(
                actor="knowledge_engine",
                action="knowledge.stale_scan",
                resource_type="knowledge_base",
                resource_id=norm_vendor or "all",
                outcome="success",
                details={"scanned": scanned, "marked_stale": len(marked)},
            )
        return StaleDetectionResult(scanned_count=scanned, marked_stale_ids=marked)

    def retrieve_verified(
        self,
        *,
        skill_id: str | None = None,
        vendor: str | None = None,
        model: str | None = None,
        firmware: str | None = None,
        limit: int = 10,
    ) -> list[KnowledgeItemDTO]:
        """Return ONLY non-stale VERIFIED items ranked by device/firmware specificity."""
        verified = self.list_items(
            status=KnowledgeStatus.VERIFIED,
            include_stale=False,
        )
        n_skill = skill_id.strip().lower() if skill_id else None
        n_vendor = vendor.strip().lower() if vendor else None
        n_model = model.strip() if model else None
        n_fw = firmware.strip() if firmware else None

        scored: list[tuple[int, KnowledgeItemDTO]] = []
        for item in verified:
            if n_skill and item.skill_id not in {n_skill, "generic"}:
                continue
            if n_vendor and item.vendor not in {n_vendor, "generic"}:
                continue
            if n_model and item.model not in {n_model, "generic"}:
                continue
            if n_fw and item.firmware not in {n_fw, "any"}:
                continue
            score = 0
            if n_skill and item.skill_id == n_skill:
                score += 2
            if n_vendor and item.vendor == n_vendor:
                score += 3
            if n_model and item.model == n_model:
                score += 4
            if n_fw and item.firmware == n_fw:
                score += 5
            scored.append((score, item))

        scored.sort(key=lambda pair: (pair[0], pair[1].confidence), reverse=True)
        return [item for _score, item in scored[:limit]]

    @staticmethod
    def _to_dto(
        row: KnowledgeItemModel,
        *,
        evidences: list[KnowledgeEvidenceModel],
    ) -> KnowledgeItemDTO:
        return KnowledgeItemDTO(
            id=row.id,
            skill_id=row.skill_id,
            vendor=row.vendor,
            model=row.model,
            firmware=row.firmware,
            context=row.context,
            content=row.content,
            status=KnowledgeStatus(row.status),
            confidence=row.confidence,
            is_stale=row.is_stale,
            version=row.version,
            created_at=row.created_at,
            last_verified_at=row.last_verified_at,
            evidences=[
                KnowledgeEvidenceDTO(
                    id=ev.id,
                    knowledge_item_id=ev.knowledge_item_id,
                    source_type=ev.source_type,
                    evidence_summary=ev.evidence_summary,
                    passed_regression=ev.passed_regression,
                    recorded_at=ev.recorded_at,
                )
                for ev in evidences
            ],
        )

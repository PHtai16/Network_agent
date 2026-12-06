"""Section-level search engine for V2 vendor handbooks and personal field notes."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from ai.knowledge.service import KnowledgeSanitizer, KnowledgeService
from ai.knowledge.vendor_docs import normalize_vendor_key
from core.exceptions import ValidationError
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.ai.knowledge.field_docs")


class FieldHandbookEntry(BaseModel):
    """Metadata entry loaded from ``references/vendors/INDEX.yaml``."""

    id: str = Field(min_length=2, max_length=64)
    vendor: str = Field(min_length=2, max_length=32)
    display_name: str = Field(min_length=2, max_length=120)
    file: str = Field(min_length=3, max_length=120)
    wave: Literal[1, 2]
    driver_status: Literal["OFFLINE_INTEGRATION_VERIFIED", "NOT_IMPLEMENTED"]
    os_families: list[str] = Field(min_length=1)
    topics: list[str] = Field(default_factory=list)
    official_portal: str = Field(min_length=10, max_length=240)


class _HandbookIndexDoc(BaseModel):
    version: int = 1
    handbooks: list[FieldHandbookEntry] = Field(default_factory=list)


class FieldDocHit(BaseModel):
    """Focused section match returned by ``search_vendor_docs`` without context bloat."""

    handbook_id: str
    vendor: str
    wave: Literal[1, 2]
    driver_status: str
    source_kind: Literal["vendor_handbook", "field_note"]
    source_file: str
    section_title: str
    official_portal: str
    snippet: str
    score: int


class FieldNoteRecord(BaseModel):
    """Metadata returned after saving a sanitized personal post-incident field note."""

    note_path: str
    title: str
    vendor: str
    knowledge_item_id: str | None = None


class FieldDocStore:
    """Indexes Markdown vendor handbooks and sanitized personal field notes cleanly."""

    def __init__(
        self,
        references_root: Path,
        *,
        redactor: SecretRedactor,
        notes_dir: Path | None = None,
    ) -> None:
        self._root = references_root
        self._vendors_dir = references_root / "vendors"
        self._notes_dir = notes_dir or (references_root / "my-notes")
        self._redactor = redactor
        self._sanitizer = KnowledgeSanitizer(redactor)
        self._index: list[FieldHandbookEntry] = []

    def load_index(self, *, force_reload: bool = False) -> list[FieldHandbookEntry]:
        """Load handbook catalog from ``references/vendors/INDEX.yaml``."""
        if self._index and not force_reload:
            return list(self._index)
        index_path = self._vendors_dir / "INDEX.yaml"
        if not index_path.is_file():
            self._index = []
            return []
        raw = yaml.safe_load(index_path.read_text(encoding="utf-8"))
        doc = _HandbookIndexDoc.model_validate(raw or {})
        self._index = list(doc.handbooks)
        return list(self._index)

    def list_handbooks(self) -> list[FieldHandbookEntry]:
        """Return all registered Markdown vendor handbooks."""
        return list(self.load_index())

    def search(
        self,
        *,
        query: str | None = None,
        vendor: str | None = None,
        topic: str | None = None,
        include_notes: bool = True,
        limit: int = 5,
        max_chars: int = 1800,
    ) -> list[FieldDocHit]:
        """Search focused Markdown sections across vendor handbooks and personal notes."""
        entries = self.load_index()
        norm_vendor = normalize_vendor_key(vendor) if vendor else None
        q_tokens = [
            tok for tok in re.split(r"[^a-z0-9_-]+", (query or "").strip().lower()) if tok
        ]
        t_tokens = [
            tok for tok in re.split(r"[^a-z0-9_-]+", (topic or "").strip().lower()) if tok
        ]
        tokens = list(dict.fromkeys([*q_tokens, *t_tokens]))

        hits: list[FieldDocHit] = []
        for entry in entries:
            if norm_vendor and normalize_vendor_key(entry.vendor) != norm_vendor:
                continue
            md_path = self._vendors_dir / entry.file
            if not md_path.is_file():
                continue
            sections = self._split_markdown_sections(md_path.read_text(encoding="utf-8"))
            for sec_title, sec_body in sections:
                score = 1
                if norm_vendor and normalize_vendor_key(entry.vendor) == norm_vendor:
                    score += 3
                head_text = f"{entry.id} {entry.vendor} {sec_title}".lower()
                body_text = sec_body.lower()
                if tokens:
                    matched = 0
                    for tok in tokens:
                        if tok in sec_title.lower():
                            score += 10
                            matched += 1
                        elif tok in body_text:
                            score += 4
                            matched += 1
                        elif tok in head_text:
                            score += 2
                            matched += 1
                    if matched == 0:
                        continue
                snippet = self._redactor.redact_text(sec_body.strip())[:max_chars]
                hits.append(
                    FieldDocHit(
                        handbook_id=entry.id,
                        vendor=entry.vendor,
                        wave=entry.wave,
                        driver_status=entry.driver_status,
                        source_kind="vendor_handbook",
                        source_file=f"references/vendors/{entry.file}",
                        section_title=sec_title,
                        official_portal=entry.official_portal,
                        snippet=snippet,
                        score=score,
                    )
                )

        if include_notes and self._notes_dir.is_dir():
            for note_file in sorted(self._notes_dir.glob("*.md")):
                if note_file.name.lower() == "readme.md":
                    continue
                content = note_file.read_text(encoding="utf-8")
                note_lower = content.lower()
                if norm_vendor and norm_vendor not in note_lower:
                    continue
                score = 2
                if tokens:
                    matched = sum(1 for tok in tokens if tok in note_lower)
                    if matched == 0:
                        continue
                    score += matched * 3
                hits.append(
                    FieldDocHit(
                        handbook_id=note_file.stem,
                        vendor=norm_vendor or "field-note",
                        wave=1,
                        driver_status="OFFLINE_INTEGRATION_VERIFIED",
                        source_kind="field_note",
                        source_file=str(note_file),
                        section_title=note_file.stem,
                        official_portal="local://references/my-notes",
                        snippet=self._redactor.redact_text(content.strip())[:max_chars],
                        score=score,
                    )
                )

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:limit]

    def save_field_note(
        self,
        *,
        title: str,
        vendor: str,
        symptom: str,
        root_cause: str,
        fix_commands: list[str] | None = None,
        tags: list[str] | None = None,
        author: str = "engineer",
        knowledge_service: KnowledgeService | None = None,
    ) -> FieldNoteRecord:
        """Sanitize and persist a personal troubleshooting field note to ``my-notes``."""
        if not title.strip() or not symptom.strip() or not root_cause.strip():
            raise ValidationError("Field note requires non-empty title, symptom, and root_cause")
        if ".." in vendor or "/" in vendor or "\\" in vendor:
            raise ValidationError("Invalid vendor identifier in field note request")

        safe_title = self._sanitizer.sanitize_text(title, field_name="title")
        safe_symptom = self._sanitizer.sanitize_text(symptom, field_name="symptom")
        safe_cause = self._sanitizer.sanitize_text(root_cause, field_name="root_cause")
        safe_cmds = [
            self._sanitizer.sanitize_text(cmd, field_name="fix_commands")
            for cmd in (fix_commands or [])
            if cmd.strip()
        ]
        norm_vendor = normalize_vendor_key(vendor) or "generic"
        safe_vendor = re.sub(r"[^a-z0-9-]+", "-", norm_vendor).strip("-")[:32] or "generic"

        now_stamp = datetime.now(UTC).strftime("%Y-%m-%d")
        slug = re.sub(r"[^a-z0-9]+", "-", safe_title.lower()).strip("-")[:48] or "note"
        self._notes_dir.mkdir(parents=True, exist_ok=True)
        notes_root = self._notes_dir.resolve()
        note_file = self._notes_dir / f"{now_stamp}_{safe_vendor}_{slug}.md"
        if not note_file.resolve().is_relative_to(notes_root):
            raise ValidationError("Refused to write field note outside notes directory")
        tag_str = ", ".join(tags or []) or "field-incident"
        body_lines = [
            f"# {safe_title}",
            "",
            f"- Ngày ghi: {now_stamp}",
            f"- Hãng: `{norm_vendor}`",
            f"- Thẻ: {tag_str}",
            f"- Người ghi: {author}",
            "",
            "## Triệu chứng",
            safe_symptom,
            "",
            "## Nguyên nhân gốc",
            safe_cause,
        ]
        if safe_cmds:
            body_lines.extend(["", "## Lệnh xử lý tham chiếu", "```text", *safe_cmds, "```"])

        note_file.write_text("\n".join(body_lines) + "\n", encoding="utf-8")

        item_id: str | None = None
        if knowledge_service is not None:
            content_parts = [f"Symptom: {safe_symptom}", f"Root cause: {safe_cause}"]
            if safe_cmds:
                content_parts.append("Commands: " + " ; ".join(safe_cmds))
            created = knowledge_service.create_candidate(
                skill_id="incident-investigation",
                vendor=norm_vendor,
                context=f"[FIELD_NOTE] {safe_title}",
                content="\n".join(content_parts),
                confidence=0.65,
                actor=author,
                strip_project_identifiers=True,
            )
            item_id = created.id

        logger.info(
            "Saved sanitized personal field note",
            extra={"context": {"path": str(note_file), "vendor": norm_vendor}},
        )
        return FieldNoteRecord(
            note_path=str(note_file),
            title=safe_title,
            vendor=norm_vendor,
            knowledge_item_id=item_id,
        )

    @staticmethod
    def _split_markdown_sections(markdown_text: str) -> list[tuple[str, str]]:
        sections: list[tuple[str, str]] = []
        current_title = "Overview"
        buffer: list[str] = []
        for line in markdown_text.splitlines():
            if line.startswith("## "):
                body = "\n".join(buffer).strip()
                if body:
                    sections.append((current_title, body))
                current_title = line[3:].strip()
                buffer = []
            else:
                buffer.append(line)
        tail = "\n".join(buffer).strip()
        if tail:
            sections.append((current_title, tail))
        return sections

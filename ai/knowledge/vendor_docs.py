"""Structured 10-vendor CLI configuration reference loader and idempotent KB seeder."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from ai.knowledge.models import KnowledgeItemDTO, KnowledgeStatus
from ai.knowledge.service import KnowledgeSanitizer, KnowledgeService
from core.exceptions import NotFoundError, ValidationError
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.ai.knowledge.vendor_docs")

CANONICAL_VENDOR_ORDER: tuple[str, ...] = (
    "cisco",
    "mikrotik",
    "fortinet",
    "juniper",
    "huawei",
    "aruba",
    "tp-link",
    "ruijie",
    "h3c",
    "peplink",
)

_VENDOR_ALIASES: dict[str, str] = {
    "cisco": "cisco",
    "ios": "cisco",
    "ios-xe": "cisco",
    "iosxe": "cisco",
    "nx-os": "cisco",
    "nxos": "cisco",
    "mikrotik": "mikrotik",
    "routeros": "mikrotik",
    "fortinet": "fortinet",
    "fortigate": "fortinet",
    "fortios": "fortinet",
    "juniper": "juniper",
    "junos": "juniper",
    "huawei": "huawei",
    "vrp": "huawei",
    "aruba": "aruba",
    "hpe-aruba": "aruba",
    "aos-cx": "aruba",
    "aoscx": "aruba",
    "aos-s": "aruba",
    "aoss": "aruba",
    "tp-link": "tp-link",
    "tplink": "tp-link",
    "omada": "tp-link",
    "jetstream": "tp-link",
    "ruijie": "ruijie",
    "rgos": "ruijie",
    "h3c": "h3c",
    "comware": "h3c",
    "comware-v7": "h3c",
    "comware-v9": "h3c",
    "peplink": "peplink",
    "pepwave": "peplink",
    "speedfusion": "peplink",
    "incontrol2": "peplink",
}

_ALLOWED_OFFICIAL_PORTALS: tuple[str, ...] = (
    "https://www.cisco.com/c/en/us/support/docs/",
    "https://help.mikrotik.com/docs/",
    "https://docs.fortinet.com/",
    "https://www.juniper.net/documentation/",
    "https://support.huawei.com/enterprise/",
    "https://www.arubanetworks.com/techdocs/",
    "https://www.tp-link.com/support/",
    "https://www.ruijienetworks.com/support/",
    "https://www.h3c.com/en/Support/Resource_Center/Technical_Documents",
    "https://www.peplink.com/support/",
    "https://api.ic.peplink.com/",
)


def normalize_vendor_key(raw: str) -> str:
    """Normalize vendor names and OS aliases to a canonical NEA vendor identifier."""
    cleaned = raw.strip().lower().replace("_", "-")
    if cleaned in _VENDOR_ALIASES:
        return _VENDOR_ALIASES[cleaned]
    return cleaned


def detect_vendors_in_text(text: str) -> list[str]:
    """Detect canonical vendor keys referenced by name or OS alias inside prompt text."""
    lower = text.lower()
    detected: list[str] = []
    for token, canonical in _VENDOR_ALIASES.items():
        pattern = re.compile(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])")
        if pattern.search(lower) and canonical not in detected:
            detected.append(canonical)
    return detected


class VendorDocCitation(BaseModel):
    """Official vendor documentation portal citation attached to a topic."""

    title: str = Field(min_length=3, max_length=240)
    url: str = Field(min_length=12, max_length=500)

    @field_validator("url")
    @classmethod
    def _validate_clean_official_url(cls, value: str) -> str:
        stripped = value.strip()
        if "vertexaisearch.cloud.google.com" in stripped:
            raise ValueError("Ephemeral grounding redirect URLs are forbidden")
        if not any(stripped.startswith(prefix) for prefix in _ALLOWED_OFFICIAL_PORTALS):
            raise ValueError(
                f"Citation URL must start with an approved official vendor portal: {stripped}"
            )
        return stripped


class VendorDocTopic(BaseModel):
    """Single vendor CLI configuration/troubleshooting reference topic."""

    topic_id: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=3, max_length=180)
    category: str = Field(min_length=2, max_length=64)
    skill_ids: list[str] = Field(min_length=1)
    os_family: str = Field(min_length=2, max_length=120)
    firmware_scope: str = Field(min_length=1, max_length=120)
    summary: str = Field(min_length=10, max_length=2000)
    cli_template: str = Field(min_length=5, max_length=6000)
    verification_commands: list[str] = Field(default_factory=list)
    rollback_commands: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    citations: list[VendorDocCitation] = Field(min_length=1)


class VendorDocPack(BaseModel):
    """Complete curated official CLI configuration pack for one network vendor."""

    vendor: str = Field(min_length=2, max_length=32)
    display_name: str = Field(min_length=2, max_length=120)
    wave: Literal[1, 2]
    driver_status: Literal["OFFLINE_INTEGRATION_VERIFIED", "NOT_IMPLEMENTED"]
    os_families: list[str] = Field(min_length=1)
    commit_model: str = Field(min_length=5, max_length=600)
    save_commands: list[str] = Field(min_length=1)
    safe_rollback_mechanism: str = Field(min_length=5, max_length=800)
    management_lockout_warnings: list[str] = Field(min_length=1)
    unresolved_caveats: list[str] = Field(default_factory=list)
    topics: list[VendorDocTopic] = Field(min_length=1)


class VendorDocSummaryDTO(BaseModel):
    """Compact summary metadata describing one loaded vendor reference pack."""

    vendor: str
    display_name: str
    wave: Literal[1, 2]
    driver_status: Literal["OFFLINE_INTEGRATION_VERIFIED", "NOT_IMPLEMENTED"]
    os_families: list[str]
    commit_model: str
    save_commands: list[str]
    safe_rollback_mechanism: str
    topic_count: int
    categories: list[str]


class VendorDocSearchHit(BaseModel):
    """Search hit returned when querying vendor CLI reference topics."""

    vendor: str
    display_name: str
    wave: Literal[1, 2]
    driver_status: Literal["OFFLINE_INTEGRATION_VERIFIED", "NOT_IMPLEMENTED"]
    topic_id: str
    title: str
    category: str
    os_family: str
    firmware_scope: str
    summary: str
    cli_template: str
    verification_commands: list[str]
    rollback_commands: list[str]
    warnings: list[str]
    citations: list[VendorDocCitation]
    score: int


class VendorIngestReport(BaseModel):
    """Result of sequentially ingesting one vendor documentation pack into SQLite KB."""

    vendor: str
    topic_count: int
    created: int
    updated: int
    skipped: int
    knowledge_status: str = KnowledgeStatus.OBSERVED.value


class VendorCorpusIngestReport(BaseModel):
    """Aggregated sequential ingestion report across multiple vendor packs."""

    vendor_order: list[str]
    reports: list[VendorIngestReport]
    total_topics: int
    total_created: int
    total_updated: int
    total_skipped: int


class VendorDocLoader:
    """Loads curated YAML vendor docs, serves redacted queries, and seeds SQLite KB."""

    def __init__(self, docs_dir: Path, *, redactor: SecretRedactor) -> None:
        self._docs_dir = docs_dir
        self._redactor = redactor
        self._sanitizer = KnowledgeSanitizer(redactor)
        self._packs: dict[str, VendorDocPack] = {}

    def load_all(self, *, force_reload: bool = False) -> int:
        """Load and validate all YAML vendor packs from ``configs/vendor_docs``."""
        if self._packs and not force_reload:
            return len(self._packs)
        if not self._docs_dir.is_dir():
            logger.warning(
                "Vendor docs directory missing",
                extra={"context": {"docs_dir": str(self._docs_dir)}},
            )
            self._packs = {}
            return 0

        loaded: dict[str, VendorDocPack] = {}
        for yaml_file in sorted(self._docs_dir.glob("*.yaml")):
            raw_obj = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            pack = VendorDocPack.model_validate(raw_obj)
            canonical = normalize_vendor_key(pack.vendor)
            if canonical in loaded:
                raise ValidationError(f"Duplicate vendor pack '{canonical}' in {yaml_file}")
            seen_topics: set[str] = set()
            for topic in pack.topics:
                if topic.topic_id in seen_topics:
                    raise ValidationError(
                        f"Duplicate topic_id '{topic.topic_id}' in {yaml_file}"
                    )
                seen_topics.add(topic.topic_id)
                if self._redactor.contains_registered_secret(topic.cli_template):
                    raise ValidationError(
                        f"Registered secret detected in {yaml_file}:{topic.topic_id}"
                    )
            loaded[canonical] = pack

        self._packs = loaded
        logger.info(
            "Loaded vendor CLI reference packs",
            extra={"context": {"count": len(self._packs), "vendors": sorted(self._packs)}},
        )
        return len(self._packs)

    def _ensure_loaded(self) -> None:
        if not self._packs:
            self.load_all()

    def list_vendors(self) -> list[VendorDocSummaryDTO]:
        """Return all loaded vendor packs ordered canonically (Wave 1 then Wave 2)."""
        self._ensure_loaded()
        ordered_keys = [k for k in CANONICAL_VENDOR_ORDER if k in self._packs]
        for extra in sorted(self._packs):
            if extra not in ordered_keys:
                ordered_keys.append(extra)
        summaries: list[VendorDocSummaryDTO] = []
        for key in ordered_keys:
            pack = self._packs[key]
            cats = list(dict.fromkeys(topic.category for topic in pack.topics))
            summaries.append(
                VendorDocSummaryDTO(
                    vendor=pack.vendor,
                    display_name=pack.display_name,
                    wave=pack.wave,
                    driver_status=pack.driver_status,
                    os_families=list(pack.os_families),
                    commit_model=self._redactor.redact_text(pack.commit_model),
                    save_commands=[self._redactor.redact_text(c) for c in pack.save_commands],
                    safe_rollback_mechanism=self._redactor.redact_text(
                        pack.safe_rollback_mechanism
                    ),
                    topic_count=len(pack.topics),
                    categories=cats,
                )
            )
        return summaries

    def get_pack(self, vendor: str, *, redact: bool = True) -> VendorDocPack:
        """Return full reference pack for a canonical vendor key or OS alias."""
        self._ensure_loaded()
        canonical = normalize_vendor_key(vendor)
        pack = self._packs.get(canonical)
        if pack is None:
            raise NotFoundError(f"Vendor reference pack not found: {vendor}")
        if not redact:
            return pack
        return self._redact_pack(pack)

    def search_topics(
        self,
        *,
        vendor: str | None = None,
        category: str | None = None,
        os_family: str | None = None,
        query: str | None = None,
        skill_id: str | None = None,
        limit: int = 10,
    ) -> list[VendorDocSearchHit]:
        """Search vendor CLI reference topics by vendor, category, skill, OS, or keywords."""
        self._ensure_loaded()
        norm_vendor = normalize_vendor_key(vendor) if vendor else None
        norm_cat = category.strip().lower() if category else None
        norm_os = os_family.strip().lower() if os_family else None
        norm_skill = skill_id.strip().lower() if skill_id else None
        tokens = [
            tok
            for tok in re.split(r"[^a-z0-9_-]+", (query or "").strip().lower())
            if tok
        ]

        hits: list[VendorDocSearchHit] = []
        for key, pack in self._packs.items():
            if norm_vendor and key != norm_vendor:
                continue
            for topic in pack.topics:
                if norm_cat and topic.category.lower() != norm_cat:
                    continue
                if norm_os and norm_os not in topic.os_family.lower():
                    continue
                if norm_skill and norm_skill not in {s.lower() for s in topic.skill_ids}:
                    continue

                score = 1
                if norm_vendor and key == norm_vendor:
                    score += 4
                if norm_cat and topic.category.lower() == norm_cat:
                    score += 5
                if tokens:
                    haystack_head = (
                        f"{topic.topic_id} {topic.title} {topic.category} {topic.os_family}"
                    ).lower()
                    haystack_body = (
                        f"{topic.summary} {topic.cli_template} {' '.join(topic.warnings)}"
                    ).lower()
                    matched_tokens = 0
                    for tok in tokens:
                        if tok in haystack_head:
                            score += 4
                            matched_tokens += 1
                        elif tok in haystack_body:
                            score += 2
                            matched_tokens += 1
                    if matched_tokens == 0:
                        continue

                hits.append(
                    VendorDocSearchHit(
                        vendor=pack.vendor,
                        display_name=pack.display_name,
                        wave=pack.wave,
                        driver_status=pack.driver_status,
                        topic_id=topic.topic_id,
                        title=topic.title,
                        category=topic.category,
                        os_family=topic.os_family,
                        firmware_scope=topic.firmware_scope,
                        summary=self._redactor.redact_text(topic.summary),
                        cli_template=self._redactor.redact_text(topic.cli_template),
                        verification_commands=[
                            self._redactor.redact_text(cmd) for cmd in topic.verification_commands
                        ],
                        rollback_commands=[
                            self._redactor.redact_text(cmd) for cmd in topic.rollback_commands
                        ],
                        warnings=[self._redactor.redact_text(w) for w in topic.warnings],
                        citations=list(topic.citations),
                        score=score,
                    )
                )

        hits.sort(
            key=lambda h: (
                h.score,
                CANONICAL_VENDOR_ORDER.index(normalize_vendor_key(h.vendor)) * -1
                if normalize_vendor_key(h.vendor) in CANONICAL_VENDOR_ORDER
                else -99,
            ),
            reverse=True,
        )
        return hits[:limit]

    def build_config_references(
        self,
        vendor: str,
        *,
        categories: list[str],
        limit: int = 6,
    ) -> list[str]:
        """Return compact redacted official CLI references for ConfigurationEngineService."""
        self._ensure_loaded()
        canonical = normalize_vendor_key(vendor)
        pack = self._packs.get(canonical)
        if pack is None:
            return []

        desired = list(dict.fromkeys(["commit_rollback", *categories]))
        refs: list[str] = []
        seen_ids: set[str] = set()
        for cat in desired:
            for topic in pack.topics:
                if topic.category.lower() == cat.lower() and topic.topic_id not in seen_ids:
                    seen_ids.add(topic.topic_id)
                    first_warn = f" Warning: {topic.warnings[0]}" if topic.warnings else ""
                    line = (
                        f"[DOC:{pack.vendor}:{topic.topic_id}] ({topic.os_family}) "
                        f"{topic.title}: {topic.summary}{first_warn} "
                        "[OFFICIAL_VENDOR_DOC | NOT_HARDWARE_VERIFIED]"
                    )
                    refs.append(self._redactor.redact_text(line))
                    if len(refs) >= limit:
                        return refs
        return refs

    @staticmethod
    def topic_marker(vendor: str, topic_id: str) -> str:
        """Return deterministic context prefix used for idempotent KnowledgeBase deduplication."""
        return f"[DOC:{normalize_vendor_key(vendor)}:{topic_id.strip()}]"

    def format_topic_context(self, pack: VendorDocPack, topic: VendorDocTopic) -> str:
        """Build deterministic marker-prefixed context string for a vendor doc topic."""
        return (
            f"{self.topic_marker(pack.vendor, topic.topic_id)} "
            f"{topic.category} | {topic.title} ({topic.os_family})"
        )

    @staticmethod
    def format_topic_content(pack: VendorDocPack, topic: VendorDocTopic) -> str:
        """Format complete official CLI snippet, verify/rollback steps & citations for KB."""
        lines: list[str] = [
            f"[{pack.display_name} | Wave {pack.wave} | Driver: {pack.driver_status}]",
            f"Summary: {topic.summary}",
            f"Commit/Save Model: {pack.commit_model}",
            f"Save Commands: {'; '.join(pack.save_commands)}",
            "CLI Reference:",
            topic.cli_template.strip(),
        ]
        if topic.verification_commands:
            lines.append("Verify: " + " ; ".join(topic.verification_commands))
        if topic.rollback_commands:
            lines.append("Rollback: " + " ; ".join(topic.rollback_commands))
        if topic.warnings:
            lines.append("Warnings: " + " | ".join(topic.warnings))
        cite_str = ", ".join(f"{c.title} ({c.url})" for c in topic.citations)
        lines.append(f"Sources: {cite_str}")
        lines.append("[OFFICIAL_VENDOR_DOC | NOT_HARDWARE_VERIFIED]")
        return "\n".join(lines)

    def ingest_vendor_pack(
        self,
        vendor: str,
        knowledge_service: KnowledgeService,
        *,
        actor: str = "vendor_doc_loader",
    ) -> VendorIngestReport:
        """Sequentially and idempotently ingest one vendor pack at OBSERVED status."""
        pack = self.get_pack(vendor, redact=False)
        existing_items = knowledge_service.list_items(
            vendor=pack.vendor,
            include_stale=True,
        )
        by_marker: dict[str, KnowledgeItemDTO] = {}
        for item in existing_items:
            if item.context.startswith("[DOC:"):
                marker = item.context.split(" ", 1)[0]
                by_marker[marker] = item

        created = 0
        updated = 0
        skipped = 0

        for topic in pack.topics:
            marker = self.topic_marker(pack.vendor, topic.topic_id)
            raw_context = self.format_topic_context(pack, topic)
            raw_content = self.format_topic_content(pack, topic)
            expected_context = self._sanitizer.sanitize_text(raw_context, field_name="context")
            expected_content = self._sanitizer.sanitize_text(raw_content, field_name="content")
            primary_skill = topic.skill_ids[0]
            model_name = topic.os_family
            fw_scope = topic.firmware_scope

            existing = by_marker.get(marker)
            if existing is not None:
                if (
                    existing.context == expected_context
                    and existing.content == expected_content
                    and existing.model == model_name
                    and existing.firmware == fw_scope
                    and not existing.is_stale
                ):
                    skipped += 1
                    continue
                knowledge_service.update_doc_item(
                    item_id=existing.id,
                    context=expected_context,
                    content=expected_content,
                    model=model_name,
                    firmware=fw_scope,
                    confidence=0.85,
                    actor=actor,
                )
                updated += 1
                continue

            item = knowledge_service.create_candidate(
                skill_id=primary_skill,
                vendor=pack.vendor,
                model=model_name,
                firmware=fw_scope,
                context=raw_context,
                content=raw_content,
                confidence=0.85,
                actor=actor,
                strip_project_identifiers=False,
            )
            cite_refs = ", ".join(f"{c.title} ({c.url})" for c in topic.citations)
            knowledge_service.add_evidence(
                item_id=item.id,
                source_type="official_vendor_docs",
                evidence_summary=(
                    f"Official CLI documentation cross-check for {pack.vendor} "
                    f"({topic.os_family}): {cite_refs}. "
                    "Official CLI documentation only; NOT simulator or hardware tested."
                ),
                passed_regression=True,
                actor=actor,
            )
            knowledge_service.promote(
                item_id=item.id,
                target_status=KnowledgeStatus.OBSERVED,
                reviewer=actor,
                reason=(
                    "Sequential official vendor doc ingestion capped at OBSERVED "
                    "(requires human review + 2 regression runs for VERIFIED)"
                ),
            )
            created += 1

        report = VendorIngestReport(
            vendor=pack.vendor,
            topic_count=len(pack.topics),
            created=created,
            updated=updated,
            skipped=skipped,
        )
        logger.info(
            "Ingested vendor CLI reference pack sequentially",
            extra={"context": report.model_dump(mode="json")},
        )
        return report

    def ingest_all_packs(
        self,
        knowledge_service: KnowledgeService,
        *,
        vendors: list[str] | None = None,
        actor: str = "vendor_doc_loader",
    ) -> VendorCorpusIngestReport:
        """Ingest vendor reference packs one-by-one in canonical Wave 1 -> Wave 2 order."""
        self._ensure_loaded()
        if vendors:
            target_order = [normalize_vendor_key(v) for v in vendors]
            for v in target_order:
                if v not in self._packs:
                    raise NotFoundError(f"Vendor reference pack not found: {v}")
        else:
            target_order = [v for v in CANONICAL_VENDOR_ORDER if v in self._packs]
            for extra in sorted(self._packs):
                if extra not in target_order:
                    target_order.append(extra)

        reports: list[VendorIngestReport] = []
        for vendor_key in target_order:
            reports.append(
                self.ingest_vendor_pack(
                    vendor_key,
                    knowledge_service,
                    actor=actor,
                )
            )

        return VendorCorpusIngestReport(
            vendor_order=target_order,
            reports=reports,
            total_topics=sum(r.topic_count for r in reports),
            total_created=sum(r.created for r in reports),
            total_updated=sum(r.updated for r in reports),
            total_skipped=sum(r.skipped for r in reports),
        )

    def _redact_pack(self, pack: VendorDocPack) -> VendorDocPack:
        return pack.model_copy(
            update={
                "commit_model": self._redactor.redact_text(pack.commit_model),
                "save_commands": [self._redactor.redact_text(c) for c in pack.save_commands],
                "safe_rollback_mechanism": self._redactor.redact_text(
                    pack.safe_rollback_mechanism
                ),
                "management_lockout_warnings": [
                    self._redactor.redact_text(w) for w in pack.management_lockout_warnings
                ],
                "unresolved_caveats": [
                    self._redactor.redact_text(u) for u in pack.unresolved_caveats
                ],
                "topics": [
                    t.model_copy(
                        update={
                            "summary": self._redactor.redact_text(t.summary),
                            "cli_template": self._redactor.redact_text(t.cli_template),
                            "verification_commands": [
                                self._redactor.redact_text(c) for c in t.verification_commands
                            ],
                            "rollback_commands": [
                                self._redactor.redact_text(c) for c in t.rollback_commands
                            ],
                            "warnings": [self._redactor.redact_text(w) for w in t.warnings],
                        }
                    )
                    for t in pack.topics
                ],
            }
        )

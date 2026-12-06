"""Explicit dependency-injection application container for NEA local runtime."""

from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from ai.knowledge import (
    FieldDocStore,
    KnowledgeService,
    VendorCorpusIngestReport,
    VendorDocLoader,
)
from ai.model_adapter import ModelAdapterRegistry
from ai.native_chat import DeterministicTaskRouter, NativeChatService
from ai.tool_registry import AiToolRegistry, ProjectContextManager
from configs.settings import NEASettings, load_settings
from core.application_services.contracts import WorkflowSummaryDTO
from core.application_services.project_service import ProjectService
from core.approval.service import ApprovalService
from core.event_bus.bus import EventBus
from core.logging import configure_logging
from core.skills.registry import SkillRegistry
from core.skills.runner import SkillRunner
from core.workflow.engine import WorkflowService
from database.session import create_db_engine, create_session_factory
from documentation.service import DocumentationService
from drivers.base.registry import build_default_registries
from network.configuration.service import ConfigurationEngineService
from network.deployment.engine import DeploymentEngine, DeploymentResultDTO
from network.discovery.engine import MultiHopDiscoveryEngine
from network.field import FieldOperationsService
from network.inventory.field_inventory import FieldDeviceInventory
from network.inventory.service import InventoryService
from network.investigation.engine import AdaptiveInvestigationEngine
from network.planning.service import NetworkPlanningService
from network.reconciliation.engine import ReconciliationEngine
from network.recovery.manager import RecoveryManager
from network.requirements.service import RequirementService
from network.topology.service import TopologyService
from network.validation.engine import ValidationEngineService
from security.audit.audit_logger import AuditLogService
from security.credentials.vault import CredentialBackend, CredentialVaultService
from security.redaction.redactor import SecretRedactor
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger("nea.core.container")


class AppContainer:
    """Explicit DI container owning database lifecycle, vault, registry, and core services."""

    def __init__(
        self,
        settings: NEASettings | None = None,
        *,
        project_root: Path | None = None,
        credential_backend: CredentialBackend | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.project_root = project_root or Path(__file__).resolve().parents[2]
        self.redactor = SecretRedactor()
        self.logger = configure_logging(
            self.settings,
            redactor=self.redactor,
            enable_console=self.settings.env != "test",
        )
        self.engine: Engine = create_db_engine(self.settings.database_url)
        self.session_factory: sessionmaker[Session] = create_session_factory(self.engine)
        self.audit_service = AuditLogService(self.session_factory, redactor=self.redactor)
        self.vault_service = CredentialVaultService(
            service_name=self.settings.vault_service_name,
            backend=credential_backend,
            redactor=self.redactor,
        )
        self.skill_registry = SkillRegistry()
        self.event_bus = EventBus(redactor=self.redactor)
        self.project_service = ProjectService(
            self.session_factory,
            audit_service=self.audit_service,
            redactor=self.redactor,
            database_url=self.settings.database_url,
        )
        self.workflow_service = WorkflowService(
            self.session_factory,
            audit_service=self.audit_service,
            redactor=self.redactor,
            event_bus=self.event_bus,
        )
        self.session_manager = ConnectionSessionManager(
            transcripts_dir=self.settings.transcripts_dir,
            redactor=self.redactor,
            vault_service=self.vault_service,
            session_factory=self.session_factory,
            audit_service=self.audit_service,
        )
        self.driver_registry, self.capability_registry = build_default_registries()
        self.inventory_service = InventoryService(
            self.session_factory,
            audit_service=self.audit_service,
        )
        self.discovery_engine = MultiHopDiscoveryEngine(
            inventory_service=self.inventory_service,
            session_manager=self.session_manager,
            driver_registry=self.driver_registry,
        )
        self.knowledge_service = KnowledgeService(
            self.session_factory,
            redactor=self.redactor,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
        )
        self.vendor_docs = VendorDocLoader(
            self.project_root / "configs" / "vendor_docs",
            redactor=self.redactor,
        )
        self.field_docs = FieldDocStore(
            self.project_root / "references",
            redactor=self.redactor,
        )
        self.field_inventory = FieldDeviceInventory(self.settings.runtime_dir / "devices.yaml")
        self.field_ops = FieldOperationsService(
            runtime_dir=self.settings.runtime_dir,
            inventory=self.field_inventory,
            vault_service=self.vault_service,
            redactor=self.redactor,
            driver_registry=self.driver_registry,
            capability_registry=self.capability_registry,
            session_manager=self.session_manager,
            audit_service=self.audit_service,
        )
        self.investigation_engine = AdaptiveInvestigationEngine(
            self.session_factory,
            knowledge_service=self.knowledge_service,
            vendor_docs=self.vendor_docs,
        )
        self.requirement_service = RequirementService(
            self.session_factory,
            project_files_dir=self.settings.runtime_dir / "project_files",
            redactor=self.redactor,
            audit_service=self.audit_service,
        )
        self.planning_service = NetworkPlanningService(
            self.session_factory,
            vault_service=self.vault_service,
            audit_service=self.audit_service,
        )
        self.topology_service = TopologyService(self.session_factory)
        self.reconciliation_engine = ReconciliationEngine(
            self.session_factory,
            inventory_service=self.inventory_service,
            topology_service=self.topology_service,
            audit_service=self.audit_service,
        )
        self.config_engine = ConfigurationEngineService(
            self.session_factory,
            backups_dir=self.settings.backups_dir,
            driver_registry=self.driver_registry,
            capability_registry=self.capability_registry,
            session_manager=self.session_manager,
            reconciliation_engine=self.reconciliation_engine,
            redactor=self.redactor,
            audit_service=self.audit_service,
            knowledge_service=self.knowledge_service,
            vendor_docs=self.vendor_docs,
        )
        self.approval_service = ApprovalService(
            self.session_factory,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
        )
        self.deployment_engine = DeploymentEngine(
            self.session_factory,
            approval_service=self.approval_service,
            config_engine=self.config_engine,
            driver_registry=self.driver_registry,
            session_manager=self.session_manager,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
            workflow_service=self.workflow_service,
            redactor=self.redactor,
        )
        self.skill_runner = SkillRunner(
            self.session_factory,
            skill_registry=self.skill_registry,
            workflow_service=self.workflow_service,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
            redactor=self.redactor,
        )
        self.validation_engine = ValidationEngineService(
            self.session_factory,
            driver_registry=self.driver_registry,
            capability_registry=self.capability_registry,
            session_manager=self.session_manager,
            redactor=self.redactor,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
        )
        self.recovery_manager = RecoveryManager(
            self.session_factory,
            config_engine=self.config_engine,
            driver_registry=self.driver_registry,
            capability_registry=self.capability_registry,
            session_manager=self.session_manager,
            redactor=self.redactor,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
        )
        self.documentation_service = DocumentationService(
            self.session_factory,
            exports_dir=self.settings.exports_dir,
            redactor=self.redactor,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
        )
        self.model_adapter_registry = ModelAdapterRegistry(
            vault_service=self.vault_service,
            redactor=self.redactor,
        )
        self.project_context_manager = ProjectContextManager(
            project_service=self.project_service,
            inventory_service=self.inventory_service,
            requirement_service=self.requirement_service,
            topology_service=self.topology_service,
            reconciliation_engine=self.reconciliation_engine,
            config_engine=self.config_engine,
            workflow_service=self.workflow_service,
            approval_service=self.approval_service,
            validation_engine=self.validation_engine,
            documentation_service=self.documentation_service,
            redactor=self.redactor,
        )
        self.ai_tool_registry = AiToolRegistry(
            project_service=self.project_service,
            inventory_service=self.inventory_service,
            requirement_service=self.requirement_service,
            topology_service=self.topology_service,
            reconciliation_engine=self.reconciliation_engine,
            config_engine=self.config_engine,
            approval_service=self.approval_service,
            workflow_service=self.workflow_service,
            skill_runner=self.skill_runner,
            validation_engine=self.validation_engine,
            documentation_service=self.documentation_service,
            context_manager=self.project_context_manager,
            audit_service=self.audit_service,
            redactor=self.redactor,
            vendor_docs=self.vendor_docs,
        )
        self.deterministic_router = DeterministicTaskRouter(
            tool_registry=self.ai_tool_registry,
            skill_registry=self.skill_registry,
        )
        self.native_chat_service = NativeChatService(
            self.session_factory,
            model_registry=self.model_adapter_registry,
            context_manager=self.project_context_manager,
            tool_registry=self.ai_tool_registry,
            deterministic_router=self.deterministic_router,
            redactor=self.redactor,
            audit_service=self.audit_service,
            event_bus=self.event_bus,
            vendor_docs=self.vendor_docs,
        )
        self.recovered_workflows: list[WorkflowSummaryDTO] = []
        self.interrupted_deployments: list[DeploymentResultDTO] = []
        self._started = False

    def startup(self) -> None:
        """Initialize runtime dirs, run Alembic migrations, load Skills, and recover workflows."""
        if self._started:
            return
        self.settings.ensure_runtime_dirs()
        self._run_migrations()

        skills_dir = self.project_root / "configs" / "skills"
        if not self.skill_registry.list_all():
            loaded = self.skill_registry.load_directory(skills_dir)
            logger.info("Loaded Skill manifests", extra={"context": {"count": loaded}})

        self.vendor_docs.load_all()
        self.field_docs.load_index()

        self.recovered_workflows = self.workflow_service.resume_pending_workflows()
        self.interrupted_deployments = self.deployment_engine.recover_interrupted_deployments()
        self._started = True

    def seed_vendor_docs(
        self,
        *,
        vendors: list[str] | None = None,
        actor: str = "vendor_doc_loader",
    ) -> VendorCorpusIngestReport:
        """Sequentially and idempotently ingest curated vendor CLI packs into KnowledgeDB."""
        self.vendor_docs.load_all()
        self.field_docs.load_index()
        return self.vendor_docs.ingest_all_packs(
            self.knowledge_service,
            vendors=vendors,
            actor=actor,
        )

    def shutdown(self) -> None:
        """Cleanly close transport sessions, dispose DB connections, and flush handlers."""
        self.session_manager.close_all()
        self.engine.dispose()
        self._started = False

    def _run_migrations(self) -> None:
        alembic_ini = self.project_root / "alembic.ini"
        cfg = Config(str(alembic_ini))
        cfg.set_main_option("script_location", str(self.project_root / "database" / "migrations"))
        cfg.set_main_option("sqlalchemy.url", self.settings.database_url)
        command.upgrade(cfg, "head")

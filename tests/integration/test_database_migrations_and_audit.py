"""Integration tests verifying Alembic 31-table migrations, constraints, and audit logs."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from core.exceptions import DatabaseError
from core.logging import correlation_context
from database.models import DeviceModel, ProjectModel, WorkflowModel
from database.session import create_db_engine, create_session_factory, session_scope
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor

EXPECTED_TABLES: frozenset[str] = frozenset(
    {
        "projects",
        "project_files",
        "requirements",
        "devices",
        "device_capabilities",
        "device_sessions",
        "device_facts",
        "interfaces",
        "vlans",
        "ip_allocations",
        "topology_nodes",
        "topology_edges",
        "reconciliation_drifts",
        "investigation_hypotheses",
        "configurations",
        "configuration_versions",
        "configuration_backups",
        "skill_runs",
        "workflows",
        "workflow_tasks",
        "workflow_events",
        "approvals",
        "deployments",
        "deployment_steps",
        "validation_runs",
        "validation_results",
        "documentation_exports",
        "knowledge_items",
        "knowledge_evidence",
        "credentials_metadata",
        "audit_logs",
    }
)


def _make_alembic_config(db_url: str) -> Config:
    root = Path(__file__).resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "database" / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


@pytest.mark.integration
def test_alembic_upgrade_downgrade_and_constraints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Alembic creates all 31 tables cleanly, enforces FKs/CHECKs, and supports downgrade."""
    db_file = tmp_path / "alembic_verify.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("NEA_DATABASE_URL", db_url)

    cfg = _make_alembic_config(db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    try:
        table_names = set(inspect(engine).get_table_names())
        assert EXPECTED_TABLES.issubset(table_names)
        assert len(EXPECTED_TABLES) == 31

        session_factory = create_session_factory(engine)

        # Foreign key constraint check: inserting device with unknown project_id fails
        with pytest.raises(DatabaseError):
            with session_scope(session_factory) as session:
                session.add(
                    DeviceModel(
                        id="dev-orphan",
                        project_id="missing-proj",
                        hostname="sw-orphan",
                        discovery_state="Discovered",
                    )
                )

        # Create valid project first
        with session_scope(session_factory) as session:
            session.add(ProjectModel(id="proj-01", name="Lab Core", environment="lab"))

        # Check constraint: disallow non-canonical discovery state such as 'Managed'
        with pytest.raises(DatabaseError):
            with session_scope(session_factory) as session:
                session.add(
                    DeviceModel(
                        id="dev-bad-state",
                        project_id="proj-01",
                        hostname="sw-1",
                        discovery_state="Managed",
                    )
                )

        # Check constraint: disallow unknown workflow state
        with pytest.raises(DatabaseError):
            with session_scope(session_factory) as session:
                session.add(
                    WorkflowModel(
                        id="wf-bad",
                        project_id="proj-01",
                        workflow_type="incident-investigation",
                        status="UNKNOWN_STATE",
                    )
                )

        # Valid device + audit log redaction persistence
        redactor = SecretRedactor()
        redactor.register_secret("SecretPppoe#123")
        audit_svc = AuditLogService(session_factory, redactor=redactor)
        with correlation_context("corr-mig-01"):
            entry = audit_svc.record(
                project_id="proj-01",
                actor="system",
                action="device.discover",
                resource_type="device",
                resource_id="dev-01",
                outcome="success",
                details={"password": "RawPassword", "note": "used SecretPppoe#123"},
            )

        assert entry.details["password"] == REDACTED_TOKEN
        assert "SecretPppoe#123" not in entry.details["note"]
        project_logs = audit_svc.list_by_project("proj-01")
        assert len(project_logs) == 1
        assert project_logs[0].correlation_id == "corr-mig-01"
        assert not hasattr(audit_svc, "delete")
        assert not hasattr(audit_svc, "update")
    finally:
        engine.dispose()

    # Verify full downgrade and re-upgrade round-trip
    command.downgrade(cfg, "base")
    engine_after_down = create_db_engine(db_url)
    try:
        remaining = set(inspect(engine_after_down).get_table_names())
        assert EXPECTED_TABLES.isdisjoint(remaining)
    finally:
        engine_after_down.dispose()

    command.upgrade(cfg, "head")
    engine_reup = create_db_engine(db_url)
    try:
        assert EXPECTED_TABLES.issubset(set(inspect(engine_reup).get_table_names()))
    finally:
        engine_reup.dispose()

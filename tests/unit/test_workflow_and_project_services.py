"""Unit and persistence tests for ProjectService, WorkflowService, and AppContainer."""

from __future__ import annotations

from pathlib import Path

import pytest

from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ConflictError, NotFoundError, ValidationError
from core.workflow import WorkflowStatus
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


@pytest.mark.unit
def test_project_lifecycle_isolation_export_import_and_db_backup(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    """ProjectService manages isolated CRUD, archive, redacted export/import, and hot backup."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        p1 = container.project_service.create_project(
            CreateProjectRequest(
                name="Campus Core", description="HQ switch network", environment="lab"
            )
        )
        assert p1.status == "active"

        with pytest.raises(ConflictError):
            container.project_service.create_project(CreateProjectRequest(name="Campus Core"))

        with pytest.raises(ValidationError):
            container.project_service.create_project(CreateProjectRequest(name="  a  "))

        wf = container.workflow_service.create_workflow(
            project_id=p1.id,
            workflow_type="network-deployment",
            current_stage="Network Design",
            checkpoint={"password": "LeakedIfNotRedacted", "vlan_count": 4},
        )
        assert wf.checkpoint["password"] == REDACTED_TOKEN
        assert wf.checkpoint["vlan_count"] == 4

        bundle = container.project_service.export_project_bundle(p1.id)
        assert bundle["project"]["name"] == "Campus Core"
        assert len(bundle["workflows"]) == 1
        assert "LeakedIfNotRedacted" not in str(bundle)

        imported = container.project_service.import_project_bundle(
            bundle, name_override="Campus Core Clone"
        )
        assert imported.id != p1.id

        archived = container.project_service.archive_project(p1.id)
        assert archived.status == "archived"
        active_only = container.project_service.list_projects(include_archived=False)
        assert [p.id for p in active_only] == [imported.id]
        all_projects = container.project_service.list_projects(include_archived=True)
        assert len(all_projects) == 2

        backup_file = tmp_path / "backups" / "nea_backup.db"
        container.project_service.backup_database(backup_file)
        assert backup_file.is_file()
        container.project_service.restore_database(backup_file)

        with pytest.raises(NotFoundError):
            container.project_service.get_project("prj_missing")
    finally:
        container.shutdown()


@pytest.mark.unit
def test_workflow_8_states_transitions_and_restart_recovery(
    tmp_runtime_settings: NEASettings,
) -> None:
    """WorkflowService enforces legal transitions and recovers active workflows on restart."""
    c1 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    c1.startup()
    try:
        proj = c1.project_service.create_project(
            CreateProjectRequest(name="Branch Rollout", environment="production")
        )
        wf_active = c1.workflow_service.create_workflow(
            project_id=proj.id,
            workflow_type="incident-investigation",
            current_stage="Intake",
        )
        wf_done = c1.workflow_service.create_workflow(
            project_id=proj.id,
            workflow_type="network-deployment",
            current_stage="Project Import",
        )

        # Illegal direct PENDING -> COMPLETED must raise ConflictError
        with pytest.raises(ConflictError):
            c1.workflow_service.transition_workflow(
                workflow_id=wf_active.id,
                target_status=WorkflowStatus.COMPLETED,
            )

        wf_active = c1.workflow_service.transition_workflow(
            workflow_id=wf_active.id,
            target_status=WorkflowStatus.RUNNING,
            current_stage="Discovery",
            checkpoint_patch={"hops_scanned": 2},
        )
        wf_active = c1.workflow_service.transition_workflow(
            workflow_id=wf_active.id,
            target_status=WorkflowStatus.WAITING_APPROVAL,
            current_stage="Human Approval",
            checkpoint_patch={"approval_level": "L2"},
        )

        # Complete second workflow so it is NOT marked for restart recovery
        c1.workflow_service.transition_workflow(
            workflow_id=wf_done.id,
            target_status=WorkflowStatus.RUNNING,
            current_stage="Handover",
        )
        c1.workflow_service.transition_workflow(
            workflow_id=wf_done.id,
            target_status=WorkflowStatus.COMPLETED,
            current_stage="Handover",
        )
        active_id = wf_active.id
        done_id = wf_done.id
    finally:
        c1.shutdown()

    # Simulate fresh process startup pointing to the same SQLite database
    c2 = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    c2.startup()
    try:
        assert [w.id for w in c2.recovered_workflows] == [active_id]
        restored = c2.workflow_service.get_workflow(active_id)
        assert restored.status == "WAITING_APPROVAL"
        assert restored.current_stage == "Human Approval"
        assert restored.checkpoint == {"hops_scanned": 2, "approval_level": "L2"}

        events = c2.workflow_service.list_events(active_id)
        assert [ev.event_type for ev in events] == [
            "workflow.created",
            "workflow.transitioned",
            "workflow.transitioned",
            "workflow.recovered",
        ]

        done_wf = c2.workflow_service.get_workflow(done_id)
        assert done_wf.status == "COMPLETED"
    finally:
        c2.shutdown()

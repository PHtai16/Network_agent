"""Phase 1 Vertical Slice integration tests covering API, SQLite persistence, and restart."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


@pytest.mark.integration
def test_phase1_vertical_slice_survives_app_restart(tmp_runtime_settings: NEASettings) -> None:
    """Create Project and Workflow over HTTP API, restart app, and verify intact recovery."""
    c1 = AppContainer(tmp_runtime_settings, credential_backend=InMemoryCredentialBackend())
    app1 = create_app(tmp_runtime_settings, container=c1)

    with TestClient(app1) as client1:
        health = client1.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["registered_skills"] == 2

        skills_resp = client1.get("/api/v1/skills")
        assert skills_resp.status_code == 200
        assert [s["id"] for s in skills_resp.json()] == [
            "incident-investigation",
            "network-deployment",
        ]

        # Create isolated projects and verify duplicate handling
        proj_a = client1.post(
            "/api/v1/projects",
            json={
                "name": "Building A Network",
                "description": "Core + 2 Access + FortiGate",
                "environment": "production",
            },
        )
        assert proj_a.status_code == 201
        project_a_id = proj_a.json()["id"]

        dup = client1.post(
            "/api/v1/projects",
            json={"name": "Building A Network", "environment": "lab"},
        )
        assert dup.status_code == 409

        proj_b = client1.post(
            "/api/v1/projects",
            json={"name": "Lab Sandbox", "environment": "lab"},
        )
        assert proj_b.status_code == 201
        project_b_id = proj_b.json()["id"]

        # Start workflow in Project A with a secret inside checkpoint (must be redacted)
        wf_resp = client1.post(
            f"/api/v1/projects/{project_a_id}/workflows",
            json={
                "workflow_type": "network-deployment",
                "current_stage": "Project Import",
                "checkpoint": {"pppoe_password": "MustNeverPersistRaw", "vlans": [10, 20]},
            },
        )
        assert wf_resp.status_code == 201
        wf_id = wf_resp.json()["id"]
        assert wf_resp.json()["checkpoint"]["pppoe_password"] == REDACTED_TOKEN

        # Advance to RUNNING -> WAITING_APPROVAL
        r1 = client1.post(
            f"/api/v1/workflows/{wf_id}/transition",
            json={
                "target_status": "RUNNING",
                "current_stage": "Reconciliation",
                "checkpoint_patch": {"drift_count": 1},
            },
        )
        assert r1.status_code == 200
        assert r1.json()["status"] == "RUNNING"

        r2 = client1.post(
            f"/api/v1/workflows/{wf_id}/transition",
            json={
                "target_status": "WAITING_APPROVAL",
                "current_stage": "Human Approval",
                "reason": "L1 reconciliation sign-off pending",
            },
        )
        assert r2.status_code == 200

        # Project B remains isolated with zero workflows
        b_wfs = client1.get(f"/api/v1/projects/{project_b_id}/workflows")
        assert b_wfs.status_code == 200
        assert b_wfs.json() == []

    # Simulate full process restart using a brand new container & FastAPI instance on same DB
    c2 = AppContainer(tmp_runtime_settings, credential_backend=InMemoryCredentialBackend())
    app2 = create_app(tmp_runtime_settings, container=c2)

    with TestClient(app2) as client2:
        health2 = client2.get("/api/v1/health")
        assert health2.status_code == 200
        assert health2.json()["recovered_workflows"] == 1

        proj_list = client2.get("/api/v1/projects")
        assert proj_list.status_code == 200
        assert {p["id"] for p in proj_list.json()} == {project_a_id, project_b_id}

        wf_after = client2.get(f"/api/v1/workflows/{wf_id}")
        assert wf_after.status_code == 200
        wf_data = wf_after.json()
        assert wf_data["status"] == "WAITING_APPROVAL"
        assert wf_data["current_stage"] == "Human Approval"
        assert wf_data["checkpoint"]["drift_count"] == 1
        assert "MustNeverPersistRaw" not in str(wf_data)

        events = client2.get(f"/api/v1/workflows/{wf_id}/events")
        assert events.status_code == 200
        assert [ev["event_type"] for ev in events.json()][-1] == "workflow.recovered"

        audit = client2.get(f"/api/v1/projects/{project_a_id}/audit")
        assert audit.status_code == 200
        assert len(audit.json()) >= 3

        missing = client2.get("/api/v1/projects/prj_unknown")
        assert missing.status_code == 404

        root_html = client2.get("/")
        assert root_html.status_code == 200
        assert "NEA - Network Engineer Agent" in root_html.text

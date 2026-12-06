"""Phase 10 integration tests: 14-section Report Generator, 7-format exports, and secret guard."""

from __future__ import annotations

import csv
import json
import struct
import zlib
from pathlib import Path

import docx
import openpyxl
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pypdf import PdfReader

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ValidationError
from network.inventory.service import DeviceRegistrationRequest, DiscoveryState
from network.planning.models import (
    CameraNvrProfileSpec,
    DeviceRole,
    DeviceRolePlan,
    NetworkPlanRequest,
    VlanPlanSpec,
    WanPppoePlan,
)
from network.requirements.models import ConfirmationStatus, ConfirmRequirementRequest
from network.validation.models import ValidationRunRequest
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN


@pytest.mark.integration
@pytest.mark.security
def test_phase10_documentation_all_7_formats_provenance_and_secret_redaction(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Export DOCX, PDF, XLSX, CSV, SVG, PNG, JSON; parse each file and assert zero leaks."""
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        proj = container.project_service.create_project(
            CreateProjectRequest(name="Phase10 Docs Building", environment="lab")
        )
        proj_other = container.project_service.create_project(
            CreateProjectRequest(name="Phase10 Other Project", environment="lab")
        )

        # Register live secrets that MUST NEVER leak into any exported file
        pppoe_secret = "IspPppoeTopSecret#10"
        enable_secret = "CoreEnableSecret!10"
        api_token = "tok_live_secret_987654"
        container.redactor.register_secret(pppoe_secret)
        container.redactor.register_secret(enable_secret)
        container.redactor.register_secret(api_token)
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="p10-wan",
                scope="wan",
                secret_value=SecretStr(pppoe_secret),
                username_hint="ftth",
            )
        )

        # Import requirement containing secrets + leave one inferred for provenance warning
        _, reqs = container.requirement_service.import_file(
            project_id=proj.id,
            filename="p10_spec.txt",
            raw_bytes=(
                f"enable secret {enable_secret}\n"
                f"pppoe_password={pppoe_secret}\n"
                "Device CORE-SW1 vendor cisco model C9300-48P ip 10.100.0.10\n"
                "VLAN 10 MGMT 10.100.10.0/24\n"
            ).encode(),
        )
        container.requirement_service.confirm_or_update_requirement(
            project_id=proj.id,
            requirement_id=reqs[0].id,
            update=ConfirmRequirementRequest(confirmation_status=ConfirmationStatus.CONFIRMED),
        )

        core = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="CORE-SW1",
                vendor="cisco",
                model="C9300-48P",
                os_version="17.9.4a",
                management_ip="10.100.0.10",
                role="core",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        edge = container.inventory_service.register_or_update_device(
            proj.id,
            DeviceRegistrationRequest(
                hostname="GW-EDGE",
                vendor="mikrotik",
                model="RB5009UG+S+",
                os_version="7.15.2",
                management_ip="10.100.0.1",
                role="router",
                discovery_state=DiscoveryState.AUTHENTICATED,
            ),
        )
        bp = container.planning_service.build_blueprint(
            NetworkPlanRequest(
                project_id=proj.id,
                vlans=[VlanPlanSpec(vlan_id=10, name="MGMT", cidr="10.100.10.0/24")],
                devices=[
                    DeviceRolePlan(
                        hostname="CORE-SW1",
                        vendor="cisco",
                        model="C9300-48P",
                        role=DeviceRole.CORE,
                        management_ip="10.100.0.10",
                    ),
                    DeviceRolePlan(
                        hostname="GW-EDGE",
                        vendor="mikrotik",
                        model="RB5009UG+S+",
                        role=DeviceRole.ROUTER,
                        management_ip="10.100.0.1",
                    ),
                ],
                camera_nvr_profile=CameraNvrProfileSpec(
                    camera_vlan_id=20,
                    camera_cidr="10.100.20.0/24",
                    nvr_vlan_id=21,
                    nvr_cidr="10.100.21.0/24",
                    nvr_static_ip="10.100.21.10",
                ),
                wan_pppoe=WanPppoePlan(
                    wan_interface="ether1",
                    isp_vlan_id=35,
                    credential_vault_key="p10-wan",
                ),
            )
        )
        # Add discovered LLDP link + expected design link so Port Mapping separates statuses
        container.inventory_service.record_discovered_link(
            project_id=proj.id,
            source_device_id=core.id,
            target_device_id=edge.id,
            source_interface="Gi1/0/48",
            target_interface="ether1",
            verification_method="LLDP",
            evidence={"protocol": "LLDP", "neighbor": "GW-EDGE"},
            confidence=0.95,
        )
        exp_nodes = container.topology_service.get_graph(proj.id, state_kind="expected").nodes
        if len(exp_nodes) >= 2:
            container.topology_service.add_expected_edge(
                project_id=proj.id,
                source_node_id=exp_nodes[0].id,
                target_node_id=exp_nodes[1].id,
                source_interface="Gi1/0/47",
                target_interface="ether2",
            )
        container.config_engine.render_and_version(
            project_id=proj.id, device_id=core.id, blueprint=bp, allow_unreconciled=True
        )
        container.validation_engine.run_validation(
            ValidationRunRequest(project_id=proj.id, offline_only=True)
        )

        # Preview must hold all 14 sections + unverified warnings
        preview = container.documentation_service.preview_report(proj.id)
        assert len(preview.sections) == 14
        assert [s.section_number for s in preview.sections] == list(range(1, 15))
        assert len(preview.unverified_warnings) >= 1

        secrets = [pppoe_secret, enable_secret, api_token]
        with TestClient(create_app(container=container)) as client:
            # 1. DOCX
            r_docx = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "docx"}
            )
            assert r_docx.status_code == 201
            docx_path = Path(r_docx.json()["file_path"])
            doc_obj = docx.Document(str(docx_path))
            docx_text = "\n".join(p.text for p in doc_obj.paragraphs) + "\n".join(
                cell.text for tbl in doc_obj.tables for row in tbl.rows for cell in row.cells
            )
            assert "Phase10 Docs Building" in docx_text
            for sec in secrets:
                assert sec not in docx_text

            # 2. PDF
            r_pdf = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "pdf"}
            )
            assert r_pdf.status_code == 201
            pdf_path = Path(r_pdf.json()["file_path"])
            reader = PdfReader(str(pdf_path))
            assert len(reader.pages) >= 1
            pdf_text = "\n".join(p.extract_text() or "" for p in reader.pages)
            assert "Phase10 Docs Building" in pdf_text
            for sec in secrets:
                assert sec not in pdf_text

            # 3. XLSX
            r_xlsx = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "xlsx"}
            )
            assert r_xlsx.status_code == 201
            xlsx_path = Path(r_xlsx.json()["file_path"])
            wb = openpyxl.load_workbook(str(xlsx_path))
            assert "Port_Mapping" in wb.sheetnames
            pm_rows = list(wb["Port_Mapping"].iter_rows(values_only=True))
            pm_statuses = {row[5] for row in pm_rows[1:] if len(row) > 5}
            assert "Verified" in pm_statuses
            assert "Inferred" in pm_statuses
            wb_text = "\n".join(
                str(cell)
                for sheet in wb.sheetnames
                for row in wb[sheet].iter_rows(values_only=True)
                for cell in row
            )
            for sec in secrets:
                assert sec not in wb_text

            # 4. CSV
            r_csv = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "csv"}
            )
            assert r_csv.status_code == 201
            csv_path = Path(r_csv.json()["file_path"])
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            assert len(csv_rows) >= 2
            assert {r["Verification Status"] for r in csv_rows} >= {"Verified", "Inferred"}
            for sec in secrets:
                assert sec not in csv_path.read_text(encoding="utf-8")

            # 5. SVG
            r_svg = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "svg"}
            )
            assert r_svg.status_code == 201
            svg_text = Path(r_svg.json()["file_path"]).read_text(encoding="utf-8")
            assert "<svg" in svg_text and "CORE-SW1" in svg_text
            for sec in secrets:
                assert sec not in svg_text

            # 6. PNG
            r_png = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "png"}
            )
            assert r_png.status_code == 201
            png_bytes = Path(r_png.json()["file_path"]).read_bytes()
            assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
            ihdr_len, ihdr_tag = struct.unpack(">I4s", png_bytes[8:16])
            assert ihdr_tag == b"IHDR" and ihdr_len == 13
            # Ensure IDAT zlib stream decompresses cleanly
            idat_len = struct.unpack(">I", png_bytes[33:37])[0]
            assert png_bytes[37:41] == b"IDAT"
            decompressed = zlib.decompress(png_bytes[41 : 41 + idat_len])
            assert len(decompressed) > 0

            # 7. JSON + Download API + cross-project isolation
            r_json = client.post(
                f"/api/v1/projects/{proj.id}/documentation/export", json={"format": "json"}
            )
            assert r_json.status_code == 201
            json_id = r_json.json()["id"]
            dl_resp = client.get(
                f"/api/v1/projects/{proj.id}/documentation/exports/{json_id}/download"
            )
            assert dl_resp.status_code == 200
            parsed_bundle = json.loads(dl_resp.text)
            assert parsed_bundle["schema_version"] == "1.0.0"
            assert len(parsed_bundle["report"]["sections"]) == 14
            for sec in secrets:
                assert sec not in dl_resp.text

            # Cross-project download rejected with 404
            bad_dl = client.get(
                f"/api/v1/projects/{proj_other.id}/documentation/exports/{json_id}/download"
            )
            assert bad_dl.status_code == 404

            # ExportRedactionGuard blocks direct leak if raw secret ever sneaks in
            try:
                container.documentation_service._guard.assert_clean_text(
                    f"leaked {pppoe_secret}", context="unit_probe"
                )
                raise AssertionError("Expected ValidationError on leaked secret")
            except ValidationError:
                pass
    finally:
        container.shutdown()
    assert REDACTED_TOKEN != ""

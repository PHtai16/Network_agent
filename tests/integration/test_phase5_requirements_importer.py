"""Phase 5 integration tests: Multi-format Requirement Importer, Parser, Conflicts, and UI API."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import docx
import openpyxl
from fastapi.testclient import TestClient

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import ValidationError
from network.requirements.models import ConfirmationStatus
from security.credentials.vault import InMemoryCredentialBackend


def _build_minimal_pdf_bytes(text: str) -> bytes:
    """Create a valid minimal single-page PDF containing searchable text."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream_data = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
            + stream_data
            + b"\nendstream\nendobj\n"
        ),
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
        .encode("latin-1")
    )
    return buf.getvalue()


def test_multi_format_importer_redacts_secrets_and_parses_inferred(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        p1 = container.project_service.create_project(
            CreateProjectRequest(name="Phase5 Import Lab", environment="lab")
        )
        p2 = container.project_service.create_project(
            CreateProjectRequest(name="Phase5 Isolated Project", environment="lab")
        )

        # Path traversal rejection
        try:
            container.requirement_service.import_file(
                project_id=p1.id,
                filename="../secrets.txt",
                raw_bytes=b"hello",
            )
            raise AssertionError("Expected ValidationError on path traversal")
        except ValidationError:
            pass

        # 1. TXT/CFG with plaintext secrets -> must redact 100% before saving to project_files
        secret_pw = "PlainTxtSecret!42"
        secret_en = "EnableVault!99"
        txt_bytes = (
            f"device CORE-SW1 vendor cisco role core ip 10.50.0.1\n"
            f"enable secret {secret_en}\n"
            f"username netops password {secret_pw}\n"
            f"vlan 10 MGMT 10.50.10.0/24 gateway 10.50.10.1\n"
            f"allow LAN to WAN service https\n"
        ).encode()
        txt_info, txt_reqs = container.requirement_service.import_file(
            project_id=p1.id,
            filename="core_notes.cfg",
            raw_bytes=txt_bytes,
        )
        assert txt_info.secrets_redacted is True
        stored_txt = Path(txt_info.storage_path).read_text(encoding="utf-8")
        assert secret_pw not in stored_txt
        assert secret_en not in stored_txt
        assert all(item.confirmation_status == ConfirmationStatus.INFERRED for item in txt_reqs)

        # 2. XLSX workbook
        wb = openpyxl.Workbook()
        ws = wb.active
        assert ws is not None
        ws.append(["vlan_id", "name", "subnet", "gateway"])
        ws.append([20, "CAMERA", "10.50.20.0/24", "10.50.20.1"])
        xlsx_buf = io.BytesIO()
        wb.save(xlsx_buf)
        _, xlsx_reqs = container.requirement_service.import_file(
            project_id=p1.id,
            filename="vlan_plan.xlsx",
            raw_bytes=xlsx_buf.getvalue(),
        )
        assert any(r.payload.get("vlan_id") == 20 for r in xlsx_reqs)

        # 3. DOCX document with table + text
        doc = docx.Document()
        doc.add_paragraph("Camera/NVR PoE surveillance segment required.")
        tbl = doc.add_table(rows=2, cols=4)
        for idx, h in enumerate(["hostname", "vendor", "role", "management_ip"]):
            tbl.rows[0].cells[idx].text = h
        for idx, val in enumerate(["FW-EDGE", "fortinet", "firewall", "10.50.0.254"]):
            tbl.rows[1].cells[idx].text = val
        docx_buf = io.BytesIO()
        doc.save(docx_buf)
        _, docx_reqs = container.requirement_service.import_file(
            project_id=p1.id,
            filename="design_brief.docx",
            raw_bytes=docx_buf.getvalue(),
        )
        assert any(r.category == "service_profile" for r in docx_reqs)
        assert any(r.payload.get("hostname") == "FW-EDGE" for r in docx_reqs)

        # 4. PDF document
        pdf_bytes = _build_minimal_pdf_bytes("vlan 30 STAFF 10.50.30.0/24")
        _, pdf_reqs = container.requirement_service.import_file(
            project_id=p1.id,
            filename="campus_scope.pdf",
            raw_bytes=pdf_bytes,
        )
        assert any(r.payload.get("vlan_id") == 30 for r in pdf_reqs)

        # 5. CSV & PNG diagram
        _, csv_reqs = container.requirement_service.import_file(
            project_id=p1.id,
            filename="routes.csv",
            raw_bytes=b"hostname,vendor,role,ip\nGW-PPPOE,mikrotik,wan,10.50.0.2\n",
        )
        assert any(r.payload.get("hostname") == "GW-PPPOE" for r in csv_reqs)

        png_header = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
        png_info, _ = container.requirement_service.import_file(
            project_id=p1.id,
            filename="topology_diagram.png",
            raw_bytes=png_header,
        )
        assert png_info.file_type == "png"
        assert container.requirement_service.list_requirements(p2.id) == []
    finally:
        container.shutdown()


def test_contradictions_missing_info_and_human_confirmation_api(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        project = container.project_service.create_project(
            CreateProjectRequest(name="Phase5 Conflicts Lab", environment="lab")
        )
        with TestClient(create_app(container=container)) as client:
            # Import conflicting specs + PPPoE missing ISP VLAN/Vault
            bad_spec = (
                "vlan 10 MGMT 10.60.10.0/24\n"
                "vlan 10 ADMIN 10.60.10.0/25\n"
                "vlan 99 GUEST\n"
                "device SW1 vendor unknown ip 10.60.0.10\n"
                "device SW2 vendor cisco ip 10.60.0.10\n"
                "allow LAN to DMZ service https\n"
                "deny LAN to DMZ service https\n"
                "WAN PPPoE dialer enabled\n"
            )
            imp = client.post(
                f"/api/v1/projects/{project.id}/requirements/import",
                json={"filename": "spec_conflict.txt", "content_text": bad_spec},
            )
            assert imp.status_code == 200
            reqs = client.get(f"/api/v1/projects/{project.id}/requirements").json()
            assert all(r["confirmation_status"] == "inferred" for r in reqs)

            analysis = client.get(
                f"/api/v1/projects/{project.id}/requirements/analysis"
            ).json()
            codes = {c["code"] for c in analysis["contradictions"]}
            missing_codes = {m["code"] for m in analysis["missing_info"]}
            assert "CONFLICTING_VLAN_DEFINITION" in codes
            assert "OVERLAPPING_SUBNET" in codes
            assert "DUPLICATE_DEVICE_IP" in codes
            assert "CONFLICTING_FIREWALL_POLICY" in codes
            assert "VLAN_MISSING_SUBNET" in missing_codes
            assert "PPPOE_MISSING_ISP_VLAN" in missing_codes
            assert "PPPOE_MISSING_VAULT_KEY" in missing_codes
            assert "DEVICE_MISSING_VENDOR" in missing_codes
            assert analysis["ready_for_planning"] is False

            # Confirm a clean project via API and verify ready_for_planning transitions to True
            clean_proj = container.project_service.create_project(
                CreateProjectRequest(name="Phase5 Clean Lab", environment="lab")
            )
            encoded = base64.b64encode(b"vlan 50 CORP 10.70.50.0/24 gateway 10.70.50.1\n").decode()
            imp2 = client.post(
                f"/api/v1/projects/{clean_proj.id}/requirements/import",
                json={"filename": "clean.txt", "content_base64": encoded},
            )
            assert imp2.status_code == 200
            clean_reqs = client.get(f"/api/v1/projects/{clean_proj.id}/requirements").json()
            assert len(clean_reqs) == 2
            for item in clean_reqs:
                patch_resp = client.patch(
                    f"/api/v1/projects/{clean_proj.id}/requirements/{item['id']}",
                    json={"confirmation_status": "confirmed"},
                )
                assert patch_resp.status_code == 200
                assert patch_resp.json()["confirmation_status"] == "confirmed"

            clean_analysis = client.get(
                f"/api/v1/projects/{clean_proj.id}/requirements/analysis"
            ).json()
            assert clean_analysis["confirmed_count"] == 2
            assert clean_analysis["inferred_count"] == 0
            assert clean_analysis["ready_for_planning"] is True
    finally:
        container.shutdown()

"""XLSX (openpyxl) and CSV exporters preserving Port Mapping verification provenance."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import openpyxl

from documentation.reports.generator import ExportRedactionGuard, NetworkDocumentationReport

_PORT_MAPPING_COLUMNS: tuple[str, ...] = (
    "Device A",
    "Interface A",
    "Device B",
    "Interface B",
    "State Kind",
    "Verification Status",
    "Verification Method",
    "Confidence",
    "Evidence",
)


def _append_rows(
    ws: openpyxl.worksheet.worksheet.Worksheet,
    rows: list[dict[str, Any]],
    *,
    guard: ExportRedactionGuard,
    default_headers: tuple[str, ...] | None = None,
) -> None:
    if not rows:
        if default_headers:
            ws.append(list(default_headers))
        else:
            ws.append(["Status"])
            ws.append(["No records available"])
        return
    headers = list(default_headers) if default_headers else list(rows[0].keys())
    ws.append(headers)
    for row in rows:
        ws.append([guard.scrub_text(str(row.get(col, ""))) for col in headers])


def export_xlsx(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Export structured multi-sheet Excel workbook with strict Port Mapping provenance."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    ws_summary = wb.active
    assert ws_summary is not None
    ws_summary.title = "Summary"
    ws_summary.append(["Field", "Value"])
    ws_summary.append(["Project ID", report.project_id])
    ws_summary.append(["Project Name", guard.scrub_text(report.project_name)])
    ws_summary.append(["Environment", report.environment])
    ws_summary.append(["Generated At", report.generated_at.isoformat()])
    ws_summary.append(["Total Sections", len(report.sections)])
    ws_summary.append(
        ["Unverified Warnings", "; ".join(report.unverified_warnings) or "None"]
    )

    section_map = {s.key: s for s in report.sections}
    sheet_specs: list[tuple[str, str, tuple[str, ...] | None]] = [
        ("Devices", "device_inventory", None),
        ("VLANs", "vlan_plan", None),
        ("IP_Plan", "ip_address_plan", None),
        ("Port_Mapping", "port_mapping_table", _PORT_MAPPING_COLUMNS),
        ("Validation_Results", "validation_investigation_and_recovery", None),
        ("Approvals", "deployment_and_approvals", None),
        ("Drifts", "reconciliation_and_configurations", None),
    ]
    for title, key, headers in sheet_specs:
        ws = wb.create_sheet(title=title)
        sec = section_map.get(key)
        rows = sec.rows if sec is not None else []
        _append_rows(ws, rows, guard=guard, default_headers=headers)

    wb.save(str(output_path))
    guard.verify_exported_file(output_path, "xlsx")
    return output_path


def export_csv(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Export Port Mapping table to UTF-8 CSV with explicit Verification Status."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(_PORT_MAPPING_COLUMNS))
        writer.writeheader()
        for row in report.port_mapping_rows:
            cleaned = {
                col: guard.scrub_text(str(row.get(col, "")))
                for col in _PORT_MAPPING_COLUMNS
            }
            writer.writerow(cleaned)
    guard.verify_exported_file(output_path, "csv")
    return output_path

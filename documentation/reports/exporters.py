"""DOCX (python-docx) and pure-Python PDF 1.4 exporters for NEA reports."""

from __future__ import annotations

import unicodedata
from pathlib import Path

import docx

from documentation.reports.generator import ExportRedactionGuard, NetworkDocumentationReport


def _ascii_pdf_safe(text: str) -> str:
    """Transliterate Unicode/Vietnamese text cleanly to Latin ASCII for PDF Helvetica."""
    replaced = text.replace("đ", "d").replace("Đ", "D")
    normalized = unicodedata.normalize("NFKD", replaced)
    ascii_only = normalized.encode("ascii", "ignore").decode("ascii")
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_docx(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Export 14-section NetworkDocumentationReport to a styled DOCX file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = docx.Document()
    doc.add_heading(f"Network Documentation Dossier: {report.project_name}", level=0)
    doc.add_paragraph(
        f"Project ID: {report.project_id} | Environment: {report.environment} | "
        f"Generated: {report.generated_at.isoformat()}"
    )

    if report.unverified_warnings:
        doc.add_heading("Unverified Data & Warnings", level=1)
        for warn in report.unverified_warnings:
            doc.add_paragraph(guard.scrub_text(warn), style="List Bullet")

    doc.add_heading("Table of Contents", level=1)
    for sec in report.sections:
        doc.add_paragraph(f"{sec.title} [{sec.provenance.upper()}]", style="List Number")

    for sec in report.sections:
        doc.add_heading(sec.title, level=1)
        doc.add_paragraph(f"Provenance: {sec.provenance.upper()} — {guard.scrub_text(sec.summary)}")
        if sec.rows:
            headers = list(sec.rows[0].keys())
            table = doc.add_table(rows=1, cols=len(headers))
            table.style = "Table Grid"
            hdr_cells = table.rows[0].cells
            for idx, col in enumerate(headers):
                hdr_cells[idx].text = str(col)
            for row_dict in sec.rows:
                row_cells = table.add_row().cells
                for idx, col in enumerate(headers):
                    val = guard.scrub_text(str(row_dict.get(col, "")))
                    row_cells[idx].text = val[:300]

    doc.save(str(output_path))
    guard.verify_exported_file(output_path, "docx")
    return output_path


def export_pdf(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Export 14-section report into a valid multi-page PDF 1.4 readable by pypdf."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = [
        f"NEA NETWORK DOCUMENTATION REPORT - {report.project_name}",
        f"Project: {report.project_id} | Env: {report.environment} | "
        f"Generated: {report.generated_at.isoformat()}",
        "",
    ]
    if report.unverified_warnings:
        lines.append("WARNINGS (UNVERIFIED DATA):")
        for w in report.unverified_warnings:
            lines.append(f"  * {guard.scrub_text(w)}")
        lines.append("")

    for sec in report.sections:
        lines.append(f"{sec.title} [{sec.provenance.upper()}]")
        lines.append(f"  {guard.scrub_text(sec.summary)}")
        for row in sec.rows[:12]:
            row_txt = ", ".join(
                f"{k}={guard.scrub_text(str(v))[:60]}" for k, v in row.items()
            )
            lines.append(f"    - {row_txt}")
        lines.append("")

    # Wrap long lines to ~86 chars and paginate at 44 lines per page
    wrapped: list[str] = []
    for raw in lines:
        safe = _ascii_pdf_safe(raw)
        if not safe:
            wrapped.append("")
            continue
        while len(safe) > 86:
            wrapped.append(safe[:86])
            safe = safe[86:]
        wrapped.append(safe)

    lines_per_page = 44
    pages = [
        wrapped[i : i + lines_per_page]
        for i in range(0, max(len(wrapped), 1), lines_per_page)
    ]

    objects: list[bytes] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Font
    page_obj_ids = [4 + idx * 2 for idx in range(len(pages))]
    kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_ref}] /Count {len(pages)} >>\nendobj\n".encode(
            "ascii"
        )
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )

    for idx, page_lines in enumerate(pages):
        page_id = 4 + idx * 2
        content_id = page_id + 1
        stream_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
        for line in page_lines:
            stream_cmds.append(f"({line}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="ignore")
        objects.append(
            (
                f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {content_id} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    pdf_parts: list[bytes] = [b"%PDF-1.4\n"]
    offsets: list[int] = [0]
    cursor = len(pdf_parts[0])
    for obj in objects:
        offsets.append(cursor)
        pdf_parts.append(obj)
        cursor += len(obj)

    xref_pos = cursor
    xref_lines = [f"xref\n0 {len(offsets)}\n", "0000000000 65535 f \n"]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n")
    trailer = (
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    )
    pdf_bytes = b"".join(pdf_parts) + "".join(xref_lines).encode("ascii") + trailer.encode("ascii")
    output_path.write_bytes(pdf_bytes)
    guard.verify_exported_file(output_path, "pdf")
    return output_path

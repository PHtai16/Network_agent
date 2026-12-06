"""SVG, pure-Python RGB PNG, and schema-versioned Project JSON topology exporters."""

from __future__ import annotations

import json
import struct
import zlib
from html import escape
from pathlib import Path
from typing import Any

from documentation.reports.generator import ExportRedactionGuard, NetworkDocumentationReport

_STATE_COLORS: dict[str, tuple[int, int, int]] = {
    "expected": (148, 163, 184),
    "discovered": (37, 99, 235),
    "verified": (22, 163, 74),
}


def _layout_positions(
    nodes: list[dict[str, Any]], width: int, height: int
) -> dict[str, tuple[int, int]]:
    if not nodes:
        return {}
    xs = [float(n.get("pos_x", 0.0)) for n in nodes]
    ys = [float(n.get("pos_y", 0.0)) for n in nodes]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    span_x = max(max_x - min_x, 1.0)
    span_y = max(max_y - min_y, 1.0)
    positions: dict[str, tuple[int, int]] = {}
    for idx, node in enumerate(nodes):
        if max_x == min_x and max_y == min_y:
            px = 120 + (idx % 4) * 180
            py = 110 + (idx // 4) * 120
        else:
            px = int(90 + ((float(node.get("pos_x", 0.0)) - min_x) / span_x) * (width - 220))
            py = int(80 + ((float(node.get("pos_y", 0.0)) - min_y) / span_y) * (height - 180))
        positions[str(node["id"])] = (px, py)
    return positions


def export_svg(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Render structured topology nodes and edges to crisp SVG without inventing links."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 960, 560
    pos = _layout_positions(report.topology_nodes, width, height)

    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        '<text x="24" y="34" fill="#f8fafc" font-family="Arial, sans-serif" '
        f'font-size="18">NEA Topology: {escape(guard.scrub_text(report.project_name))}</text>',
        '<text x="24" y="54" fill="#94a3b8" font-family="Arial, sans-serif" '
        'font-size="12">Dashed Grey=Expected | Blue=Discovered | Green=Verified</text>',
    ]

    for edge in report.topology_edges:
        p1 = pos.get(str(edge["source_node_id"]))
        p2 = pos.get(str(edge["target_node_id"]))
        if p1 is None or p2 is None:
            continue
        state = str(edge.get("state_kind", "expected"))
        rgb = _STATE_COLORS.get(state, (148, 163, 184))
        color = f"rgb({rgb[0]},{rgb[1]},{rgb[2]})"
        dash = ' stroke-dasharray="6 4"' if state == "expected" else ""
        lines.append(
            f'<line x1="{p1[0]}" y1="{p1[1]}" x2="{p2[0]}" y2="{p2[1]}" '
            f'stroke="{color}" stroke-width="2.5"{dash}/>'
        )
        mx, my = (p1[0] + p2[0]) // 2, (p1[1] + p2[1]) // 2
        label = escape(
            f"{edge.get('source_interface', '')} -> {edge.get('target_interface', '')}"
        )
        lines.append(
            f'<text x="{mx}" y="{my - 6}" fill="#cbd5e1" font-family="Arial, sans-serif" '
            f'font-size="10" text-anchor="middle">{label}</text>'
        )

    for node in report.topology_nodes:
        nid = str(node["id"])
        px, py = pos[nid]
        state = str(node.get("state_kind", "expected"))
        rgb = _STATE_COLORS.get(state, (148, 163, 184))
        stroke = f"rgb({rgb[0]},{rgb[1]},{rgb[2]})"
        lbl = escape(guard.scrub_text(str(node.get("label", nid))))
        lines.append(
            f'<rect x="{px - 64}" y="{py - 22}" width="128" height="44" rx="8" '
            f'fill="#1e293b" stroke="{stroke}" stroke-width="2"/>'
        )
        lines.append(
            f'<text x="{px}" y="{py + 4}" fill="#f8fafc" font-family="Arial, sans-serif" '
            f'font-size="12" text-anchor="middle">{lbl}</text>'
        )

    lines.append("</svg>")
    output_path.write_text("\n".join(lines), encoding="utf-8")
    guard.verify_exported_file(output_path, "svg")
    return output_path


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _draw_line(
    canvas: bytearray,
    width: int,
    height: int,
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    rgb: tuple[int, int, int],
) -> None:
    steps = max(abs(x1 - x0), abs(y1 - y0), 1)
    for step in range(steps + 1):
        x = x0 + (x1 - x0) * step // steps
        y = y0 + (y1 - y0) * step // steps
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                px, py = x + dx, y + dy
                if 0 <= px < width and 0 <= py < height:
                    off = (py * width + px) * 3
                    canvas[off : off + 3] = bytes(rgb)


def _draw_rect(
    canvas: bytearray,
    width: int,
    height: int,
    x0: int,
    y0: int,
    w: int,
    h: int,
    fill: tuple[int, int, int],
    border: tuple[int, int, int],
) -> None:
    for y in range(max(0, y0), min(height, y0 + h)):
        for x in range(max(0, x0), min(width, x0 + w)):
            is_border = x - x0 < 2 or (x0 + w - 1 - x) < 2 or y - y0 < 2 or (y0 + h - 1 - y) < 2
            off = (y * width + x) * 3
            canvas[off : off + 3] = bytes(border if is_border else fill)


def export_png(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Render topology canvas directly to an RGB PNG image using stdlib zlib."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 800, 480
    bg = bytes((15, 23, 42))
    canvas = bytearray(bg * (width * height))
    pos = _layout_positions(report.topology_nodes, width, height)

    for edge in report.topology_edges:
        p1 = pos.get(str(edge["source_node_id"]))
        p2 = pos.get(str(edge["target_node_id"]))
        if p1 is not None and p2 is not None:
            rgb = _STATE_COLORS.get(str(edge.get("state_kind", "expected")), (148, 163, 184))
            _draw_line(canvas, width, height, p1[0], p1[1], p2[0], p2[1], rgb)

    for node in report.topology_nodes:
        nid = str(node["id"])
        px, py = pos[nid]
        rgb = _STATE_COLORS.get(str(node.get("state_kind", "expected")), (148, 163, 184))
        _draw_rect(canvas, width, height, px - 52, py - 18, 104, 36, (30, 41, 59), rgb)

    raw_rows = bytearray()
    stride = width * 3
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        start = y * stride
        raw_rows.extend(canvas[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    output_path.write_bytes(png_bytes)
    guard.verify_exported_file(output_path, "png")
    return output_path


def export_project_json(
    report: NetworkDocumentationReport,
    output_path: Path,
    *,
    guard: ExportRedactionGuard,
) -> Path:
    """Export schema-versioned redacted project documentation JSON bundle."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "schema_version": "1.0.0",
        "exporter": "nea-documentation-engine",
        "report": guard.scrub_mapping(report.model_dump(mode="json")),
    }
    output_path.write_text(
        json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    guard.verify_exported_file(output_path, "json")
    return output_path

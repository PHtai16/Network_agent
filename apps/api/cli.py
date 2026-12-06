"""CLI launcher for NEA Local Runtime and health verification (--check)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import uvicorn

from apps.api.main import create_app
from configs.settings import load_settings
from core.application_services.container import AppContainer


def build_parser() -> argparse.ArgumentParser:
    """Create argument parser for the ``nea`` runtime launcher."""
    parser = argparse.ArgumentParser(
        prog="nea",
        description="Network Engineer Agent (NEA) Local-First Runtime",
    )
    parser.add_argument("--host", default=None, help="Bind address (default from NEASettings)")
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="TCP port (default from NEASettings)",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=None,
        help="Runtime directory holding nea.db, logs, backups, and exports",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run Alembic migrations and container startup diagnostics, then exit",
    )
    parser.add_argument(
        "--seed-vendor-docs",
        action="store_true",
        help="Sequentially and idempotently ingest all 8 curated vendor CLI packs into KnowledgeDB",
    )
    parser.add_argument(
        "--vendor",
        action="append",
        default=None,
        help="Optional vendor key filter when used with --seed-vendor-docs (repeatable)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run health diagnostic (--check), seed vendor docs, or serve NEA Local Web App."""
    args = build_parser().parse_args(argv)
    overrides: dict[str, object] = {}
    if args.host:
        overrides["api_host"] = args.host
    if args.port:
        overrides["api_port"] = args.port
    if args.runtime_dir is not None:
        overrides["runtime_dir"] = args.runtime_dir
        overrides["database_url"] = (
            f"sqlite:///{(args.runtime_dir / 'nea.db').resolve().as_posix()}"
        )

    settings = load_settings(**overrides)
    if args.seed_vendor_docs:
        container = AppContainer(settings)
        container.startup()
        try:
            report = container.seed_vendor_docs(vendors=args.vendor or None)
            print(report.model_dump_json(indent=2))
            return 0
        finally:
            container.shutdown()

    if args.check:
        container = AppContainer(settings)
        container.startup()
        try:
            projects = len(container.project_service.list_projects(include_archived=True))
            skills = len(container.skill_registry.list_all())
            vendor_packs = len(container.vendor_docs.list_vendors())
            payload = {
                "status": "ok",
                "env": settings.env,
                "runtime_dir": str(settings.runtime_dir),
                "registered_skills": skills,
                "vendor_doc_packs": vendor_packs,
                "projects": projects,
            }
            print(json.dumps(payload))
            return 0
        finally:
            container.shutdown()

    app = create_app(settings)
    uvicorn.run(app, host=settings.api_host, port=settings.api_port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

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
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run health diagnostic (--check) or serve NEA Local Web App via uvicorn."""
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
    if args.check:
        container = AppContainer(settings)
        container.startup()
        try:
            projects = len(container.project_service.list_projects(include_archived=True))
            skills = len(container.skill_registry.list_all())
            payload = {
                "status": "ok",
                "env": settings.env,
                "runtime_dir": str(settings.runtime_dir),
                "registered_skills": skills,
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

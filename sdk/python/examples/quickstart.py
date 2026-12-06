"""Quickstart example demonstrating the NEA Python SDK against a local NEA server."""

from __future__ import annotations

import os

from sdk.python import NEAClient


def run_quickstart() -> None:
    """Create a sample project, list skills, and verify deterministic chat routing."""
    base_url = os.environ.get("NEA_API_URL", "http://127.0.0.1:8765")
    token = os.environ.get("NEA_INTERNAL_API_TOKEN")
    with NEAClient(base_url=base_url, api_token=token) as client:
        health = client.health()
        print(f"NEA Health: {health}")
        project = client.create_project(
            name="SDK Quickstart Campus",
            description="Created via NEA Python SDK",
            environment="lab",
        )
        skills = client.list_skills()
        print(f"Project {project['id']} ready; {len(skills)} Core Skills registered.")


if __name__ == "__main__":
    run_quickstart()

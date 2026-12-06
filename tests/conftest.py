"""Shared pytest fixtures for NEA unit and integration tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from configs.settings import NEASettings


@pytest.fixture
def tmp_runtime_settings(tmp_path: Path) -> NEASettings:
    """Provide isolated test settings backed by a temporary directory."""
    db_path = tmp_path / "nea_test.db"
    settings = NEASettings(
        env="test",
        runtime_dir=tmp_path / "runtime",
        database_url=f"sqlite:///{db_path.as_posix()}",
        log_level="DEBUG",
        vault_service_name="nea-pytest-vault",
    )
    settings.ensure_runtime_dirs()
    return settings

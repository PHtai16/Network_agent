"""Unit tests for runtime configuration and standardized exceptions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr
from pydantic import ValidationError as PydanticValidationError

from configs.settings import NEASettings, load_settings
from core.exceptions import (
    ApprovalInvalidatedError,
    ApprovalRequiredError,
    AuthorizationError,
    ConfigurationError,
    ConnectionError,
    DatabaseError,
    DeviceError,
    NEAError,
    NotFoundError,
    TimeoutError,
    ValidationError,
)


@pytest.mark.unit
def test_settings_defaults_and_runtime_dirs(tmp_path: Path) -> None:
    """Settings expose local-first defaults and create runtime folders safely."""
    settings = load_settings(runtime_dir=tmp_path / "nea_runtime")
    settings.ensure_runtime_dirs()

    assert settings.env == "development"
    assert settings.approval_strict_mode is True
    assert settings.api_host == "127.0.0.1"
    assert settings.logs_dir.is_dir()
    assert settings.backups_dir.is_dir()
    assert settings.exports_dir.is_dir()
    assert settings.transcripts_dir.is_dir()


@pytest.mark.unit
def test_settings_env_override_and_secret_masking(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Environment overrides apply cleanly and to_safe_dict hides tokens."""
    monkeypatch.setenv("NEA_ENV", "test")
    monkeypatch.setenv("NEA_API_PORT", "9100")
    monkeypatch.setenv("NEA_INTERNAL_API_TOKEN", "super-secret-api-token-value")

    settings = NEASettings(runtime_dir=tmp_path / "rt")
    safe = settings.to_safe_dict()

    assert settings.env == "test"
    assert settings.api_port == 9100
    assert isinstance(settings.internal_api_token, SecretStr)
    assert safe["internal_api_token"] == "[REDACTED]"
    assert "super-secret-api-token-value" not in str(safe)


@pytest.mark.unit
@pytest.mark.parametrize(
    "kwargs",
    [
        {"api_port": 80},
        {"api_port": 70000},
        {"database_url": "mysql://localhost/nea"},
        {"api_host": "   "},
        {"log_level": "TRACE"},
    ],
)
def test_settings_reject_invalid_values(kwargs: dict[str, Any]) -> None:
    """Boundary and invalid configuration inputs raise Pydantic validation error."""
    with pytest.raises(PydanticValidationError):
        load_settings(**kwargs)


@pytest.mark.unit
def test_exception_hierarchy_and_serialization() -> None:
    """Domain exceptions serialize cleanly and preserve inheritance."""
    err = ApprovalRequiredError(
        "L3 approval required for WAN change",
        details={"device_id": "rtr-01", "tier": "L3"},
    )
    assert isinstance(err, AuthorizationError)
    assert isinstance(err, NEAError)
    assert err.to_dict() == {
        "code": "APPROVAL_REQUIRED",
        "message": "L3 approval required for WAN change",
        "details": {"device_id": "rtr-01", "tier": "L3"},
    }

    subclasses = [
        ValidationError("bad input"),
        ApprovalInvalidatedError("diff changed"),
        ConnectionError("ssh refused"),
        TimeoutError("timed out"),
        DeviceError("ios error"),
        ConfigurationError("invalid vlan"),
        DatabaseError("sqlite busy"),
        NotFoundError("missing project"),
    ]
    for item in subclasses:
        assert isinstance(item, NEAError)
        assert item.code

"""Local-first runtime configuration using Pydantic v2 settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class NEASettings(BaseSettings):
    """Typed runtime settings for Network Engineer Agent.

    Settings are loaded from environment variables prefixed with ``NEA_``
    and optional local ``.env`` files. Secrets use ``SecretStr`` and are
    redacted in ``to_safe_dict()``.
    """

    model_config = SettingsConfigDict(
        env_prefix="NEA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Literal["development", "test", "production"] = "development"
    runtime_dir: Path = Field(default=Path(".runtime"))
    database_url: str = Field(default="sqlite:///.runtime/nea.db")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_max_bytes: int = Field(default=10_485_760, ge=1024, le=104_857_600)
    log_backup_count: int = Field(default=5, ge=1, le=30)
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8765, ge=1024, le=65535)
    api_rate_limit_per_minute: int = Field(default=600, ge=1, le=100_000)
    approval_strict_mode: bool = True
    vault_service_name: str = Field(default="nea-local-vault", min_length=3, max_length=128)
    internal_api_token: SecretStr | None = None

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        """Ensure database URL uses a supported local or relational scheme."""
        normalized = value.strip()
        if not normalized.startswith(("sqlite:///", "postgresql://", "postgresql+psycopg://")):
            raise ValueError("database_url must start with sqlite:/// or postgresql://")
        return normalized

    @field_validator("api_host")
    @classmethod
    def validate_api_host(cls, value: str) -> str:
        """Reject empty host bindings."""
        host = value.strip()
        if not host:
            raise ValueError("api_host must not be empty")
        return host

    @property
    def logs_dir(self) -> Path:
        """Return directory for structured rotating log files."""
        return self.runtime_dir / "logs"

    @property
    def backups_dir(self) -> Path:
        """Return directory for device configuration backups."""
        return self.runtime_dir / "backups"

    @property
    def exports_dir(self) -> Path:
        """Return directory for generated project reports and exports."""
        return self.runtime_dir / "exports"

    @property
    def transcripts_dir(self) -> Path:
        """Return directory for redacted device session transcripts."""
        return self.runtime_dir / "transcripts"

    def ensure_runtime_dirs(self) -> None:
        """Create local runtime directories if they do not exist."""
        for directory in (
            self.runtime_dir,
            self.logs_dir,
            self.backups_dir,
            self.exports_dir,
            self.transcripts_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize settings with secret values masked."""
        data = self.model_dump()
        data["runtime_dir"] = str(self.runtime_dir)
        if self.internal_api_token is not None:
            data["internal_api_token"] = "[REDACTED]"  # noqa: S105
        return data


def load_settings(**overrides: Any) -> NEASettings:
    """Create a validated ``NEASettings`` instance with explicit overrides.

    Args:
        **overrides: Keyword overrides passed directly to ``NEASettings``.

    Returns:
        Validated ``NEASettings`` instance.
    """
    return NEASettings(**overrides)

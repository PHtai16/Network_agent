"""Provider-agnostic AI Model Adapter models."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ModelProviderType(StrEnum):
    """Supported LLM backend adapter types."""

    OPENAI_COMPATIBLE = "openai_compatible"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    OLLAMA = "ollama"
    CUSTOM = "custom"


class ModelCapabilityMetadata(BaseModel):
    """Declared capabilities for a registered model provider."""

    supports_tools: bool = True
    supports_json_schema: bool = True
    max_context_tokens: int = Field(default=32768, ge=512, le=2_000_000)
    local_only: bool = False


class ModelProviderConfig(BaseModel):
    """Configuration for a model provider without storing raw plaintext secrets."""

    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    name: str = Field(min_length=1, max_length=128)
    provider_type: ModelProviderType = ModelProviderType.OPENAI_COMPATIBLE
    base_url: str = Field(min_length=4, max_length=512)
    model_name: str = Field(min_length=1, max_length=128)
    api_key_vault_key: str | None = Field(default=None, max_length=128)
    timeout_seconds: float = Field(default=15.0, ge=0.1, le=300.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    retry_backoff_seconds: float = Field(default=0.1, ge=0.0, le=10.0)
    enabled: bool = True
    capabilities: ModelCapabilityMetadata = Field(default_factory=ModelCapabilityMetadata)


class ModelRequest(BaseModel):
    """Prompt payload sent to an external or local model provider."""

    provider_id: str | None = None
    system_prompt: str = ""
    messages: list[dict[str, str]] = Field(default_factory=list)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=1, le=128_000)
    response_format: dict[str, Any] | None = None


class ModelUsage(BaseModel):
    """Token and cost telemetry reported verbatim by provider (None when omitted)."""

    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    estimated_cost_usd: float | None = None


class ProviderCallErrorKind(StrEnum):
    """Classification for model adapter transport or payload errors."""

    UNCONFIGURED = "unconfigured"
    OFFLINE = "offline"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UPSTREAM_ERROR = "upstream_error"
    INVALID_SCHEMA = "invalid_schema"


class ModelResponse(BaseModel):
    """Normalized structured response from a model provider."""

    provider_id: str
    model_name: str
    content: str
    usage: ModelUsage = Field(default_factory=ModelUsage)
    attempts: int = 1
    latency_ms: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_finish_reason: str | None = None

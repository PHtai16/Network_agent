"""Provider-agnostic AI Model Adapter Registry with timeout, retry, and redaction."""

from __future__ import annotations

import ipaddress
import logging
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from ai.model_adapter.models import (
    ModelProviderConfig,
    ModelProviderType,
    ModelRequest,
    ModelResponse,
    ModelUsage,
    ProviderCallErrorKind,
)
from core.exceptions import NEAError, NotFoundError, ValidationError
from security.credentials.vault import CredentialVaultService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger(__name__)


_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
    }
)


def _validate_provider_base_url(base_url: str) -> None:
    """Reject non-HTTP(S) schemes and link-local/metadata SSRF endpoints."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValidationError(
            f"AI provider base_url must use http:// or https:// with a valid host: {base_url}"
        )
    host = parsed.hostname.strip().lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValidationError(f"AI provider base_url targets blocked metadata host: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        raise ValidationError(
            f"AI provider base_url targets forbidden link-local or unspecified IP: {host}"
        )


class ModelProviderError(NEAError):
    """Raised when an AI provider call fails cleanly without disrupting NEA core."""

    def __init__(
        self,
        message: str,
        *,
        kind: ProviderCallErrorKind,
        provider_id: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(
            message,
            code=f"AI_PROVIDER_{kind.value.upper()}",
            details={
                "kind": kind.value,
                "provider_id": provider_id,
                "status_code": status_code,
            },
        )
        self.kind = kind
        self.provider_id = provider_id
        self.status_code = status_code


class ModelAdapterRegistry:
    """Manages multiple LLM provider configs and executes bounded HTTP invocations."""

    def __init__(
        self,
        *,
        vault_service: CredentialVaultService | None = None,
        redactor: SecretRedactor | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._vault = vault_service
        self._redactor = redactor
        self._transport = transport
        self._providers: dict[str, ModelProviderConfig] = {}
        self._default_provider_id: str | None = None

    def register_provider(
        self,
        config: ModelProviderConfig,
        *,
        set_default: bool = False,
    ) -> ModelProviderConfig:
        """Register or update a model provider configuration."""
        _validate_provider_base_url(config.base_url)
        self._providers[config.id] = config
        if set_default or self._default_provider_id is None:
            if config.enabled:
                self._default_provider_id = config.id
        logger.info(
            "Registered AI model provider",
            extra={
                "context": {
                    "provider_id": config.id,
                    "provider_type": config.provider_type.value,
                    "model_name": config.model_name,
                    "enabled": config.enabled,
                }
            },
        )
        return config

    def set_default_provider(self, provider_id: str) -> ModelProviderConfig:
        """Select the active default provider ID."""
        cfg = self._providers.get(provider_id)
        if cfg is None:
            raise NotFoundError(f"AI provider not found: {provider_id}")
        if not cfg.enabled:
            raise ValidationError(f"AI provider '{provider_id}' is disabled")
        self._default_provider_id = provider_id
        return cfg

    def list_providers(self) -> list[ModelProviderConfig]:
        """Return all configured providers without exposing credential secrets."""
        return [self._providers[key] for key in sorted(self._providers)]

    def get_default_provider(self) -> ModelProviderConfig | None:
        """Return the active default enabled provider or None if unconfigured."""
        if self._default_provider_id and self._default_provider_id in self._providers:
            cfg = self._providers[self._default_provider_id]
            if cfg.enabled:
                return cfg
        for key in sorted(self._providers):
            if self._providers[key].enabled:
                return self._providers[key]
        return None

    def set_transport(self, transport: httpx.BaseTransport | None) -> None:
        """Override underlying httpx transport (primarily for offline/mock testing)."""
        self._transport = transport

    def generate(self, request: ModelRequest) -> ModelResponse:
        """Invoke configured provider with timeout, bounded retry, and honest usage."""
        cfg = self._resolve_provider(request.provider_id)
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if cfg.api_key_vault_key and self._vault is not None:
            secret = self._vault.retrieve_secret(cfg.api_key_vault_key)
            if self._redactor is not None:
                self._redactor.register_secret(secret)
            if cfg.provider_type == ModelProviderType.ANTHROPIC:
                headers["x-api-key"] = secret
            else:
                headers["Authorization"] = f"Bearer {secret}"

        endpoint = self._build_endpoint(cfg)
        body = self._build_payload(cfg, request)
        max_attempts = 1 + cfg.max_retries
        last_error: ModelProviderError | None = None
        started = time.monotonic()

        with httpx.Client(
            timeout=cfg.timeout_seconds,
            transport=self._transport,
            follow_redirects=False,
        ) as client:
            for attempt in range(1, max_attempts + 1):
                try:
                    resp = client.post(endpoint, headers=headers, json=body)
                except httpx.TimeoutException as exc:
                    last_error = ModelProviderError(
                        f"AI provider '{cfg.id}' timed out on attempt {attempt}",
                        kind=ProviderCallErrorKind.TIMEOUT,
                        provider_id=cfg.id,
                    )
                    logger.warning(
                        "AI provider timeout",
                        extra={"context": {"provider_id": cfg.id, "attempt": attempt}},
                    )
                    if attempt < max_attempts and cfg.retry_backoff_seconds > 0:
                        time.sleep(cfg.retry_backoff_seconds * attempt)
                    if attempt == max_attempts:
                        raise last_error from exc
                    continue
                except httpx.HTTPError as exc:
                    last_error = ModelProviderError(
                        f"AI provider '{cfg.id}' unreachable: {type(exc).__name__}",
                        kind=ProviderCallErrorKind.OFFLINE,
                        provider_id=cfg.id,
                    )
                    if attempt < max_attempts and cfg.retry_backoff_seconds > 0:
                        time.sleep(cfg.retry_backoff_seconds * attempt)
                    if attempt == max_attempts:
                        raise last_error from exc
                    continue

                if resp.status_code == 429:
                    last_error = ModelProviderError(
                        f"AI provider '{cfg.id}' rate limited (HTTP 429)",
                        kind=ProviderCallErrorKind.RATE_LIMITED,
                        provider_id=cfg.id,
                        status_code=429,
                    )
                    if attempt < max_attempts and cfg.retry_backoff_seconds > 0:
                        time.sleep(cfg.retry_backoff_seconds * attempt)
                    if attempt == max_attempts:
                        raise last_error
                    continue

                if resp.status_code >= 500:
                    last_error = ModelProviderError(
                        f"AI provider '{cfg.id}' returned HTTP {resp.status_code}",
                        kind=ProviderCallErrorKind.UPSTREAM_ERROR,
                        provider_id=cfg.id,
                        status_code=resp.status_code,
                    )
                    if attempt < max_attempts and cfg.retry_backoff_seconds > 0:
                        time.sleep(cfg.retry_backoff_seconds * attempt)
                    if attempt == max_attempts:
                        raise last_error
                    continue

                if resp.status_code >= 400:
                    raise ModelProviderError(
                        f"AI provider '{cfg.id}' rejected request with HTTP {resp.status_code}",
                        kind=ProviderCallErrorKind.UPSTREAM_ERROR,
                        provider_id=cfg.id,
                        status_code=resp.status_code,
                    )

                latency_ms = int((time.monotonic() - started) * 1000)
                return self._parse_response(cfg, resp, attempts=attempt, latency_ms=latency_ms)

        if last_error is not None:
            raise last_error
        raise ModelProviderError(
            f"AI provider '{cfg.id}' failed after {max_attempts} attempt(s)",
            kind=ProviderCallErrorKind.UPSTREAM_ERROR,
            provider_id=cfg.id,
        )

    def _resolve_provider(self, provider_id: str | None) -> ModelProviderConfig:
        if provider_id is not None:
            cfg = self._providers.get(provider_id)
            if cfg is None:
                raise ModelProviderError(
                    f"AI provider '{provider_id}' is not registered",
                    kind=ProviderCallErrorKind.UNCONFIGURED,
                    provider_id=provider_id,
                )
            if not cfg.enabled:
                raise ModelProviderError(
                    f"AI provider '{provider_id}' is disabled",
                    kind=ProviderCallErrorKind.UNCONFIGURED,
                    provider_id=provider_id,
                )
            return cfg
        cfg = self.get_default_provider()
        if cfg is None:
            raise ModelProviderError(
                "No AI model provider is configured or enabled",
                kind=ProviderCallErrorKind.UNCONFIGURED,
            )
        return cfg

    @staticmethod
    def _build_endpoint(cfg: ModelProviderConfig) -> str:
        base = cfg.base_url.rstrip("/")
        if cfg.provider_type == ModelProviderType.ANTHROPIC:
            return f"{base}/v1/messages"
        if cfg.provider_type == ModelProviderType.OLLAMA:
            return f"{base}/api/chat"
        return f"{base}/v1/chat/completions"

    @staticmethod
    def _build_payload(cfg: ModelProviderConfig, request: ModelRequest) -> dict[str, Any]:
        msgs: list[dict[str, str]] = []
        if request.system_prompt:
            msgs.append({"role": "system", "content": request.system_prompt})
        msgs.extend(request.messages)
        payload: dict[str, Any] = {
            "model": cfg.model_name,
            "messages": msgs,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.response_format and cfg.capabilities.supports_json_schema:
            payload["response_format"] = request.response_format
        return payload

    def _parse_response(
        self,
        cfg: ModelProviderConfig,
        response: httpx.Response,
        *,
        attempts: int,
        latency_ms: int,
    ) -> ModelResponse:
        try:
            data = response.json()
        except ValueError as exc:
            raise ModelProviderError(
                f"AI provider '{cfg.id}' returned non-JSON body",
                kind=ProviderCallErrorKind.INVALID_SCHEMA,
                provider_id=cfg.id,
            ) from exc

        if not isinstance(data, dict):
            raise ModelProviderError(
                f"AI provider '{cfg.id}' returned unexpected JSON root type",
                kind=ProviderCallErrorKind.INVALID_SCHEMA,
                provider_id=cfg.id,
            )

        content = self._extract_content(cfg, data)
        if self._redactor is not None:
            content = self._redactor.redact_text(content)

        usage_raw = data.get("usage")
        usage = ModelUsage()
        if isinstance(usage_raw, dict):
            usage = ModelUsage(
                prompt_tokens=usage_raw.get("prompt_tokens"),
                completion_tokens=usage_raw.get("completion_tokens"),
                total_tokens=usage_raw.get("total_tokens"),
                estimated_cost_usd=usage_raw.get("estimated_cost_usd"),
            )

        finish_reason: str | None = None
        choices = data.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            finish_reason = choices[0].get("finish_reason")

        return ModelResponse(
            provider_id=cfg.id,
            model_name=cfg.model_name,
            content=content,
            usage=usage,
            attempts=attempts,
            latency_ms=latency_ms,
            raw_finish_reason=finish_reason,
        )

    @staticmethod
    def _extract_content(cfg: ModelProviderConfig, data: dict[str, Any]) -> str:
        # OpenAI-compatible choices[0].message.content
        choices = data.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = choices[0].get("message")
            if isinstance(msg, dict):
                choice_text = msg.get("content")
                if isinstance(choice_text, str):
                    return choice_text
        # Ollama message.content
        msg = data.get("message")
        if isinstance(msg, dict):
            ollama_text = msg.get("content")
            if isinstance(ollama_text, str):
                return ollama_text
        # Anthropic content[0].text
        content_blocks = data.get("content")
        if (
            isinstance(content_blocks, list)
            and content_blocks
            and isinstance(content_blocks[0], dict)
        ):
            block_text = content_blocks[0].get("text")
            if isinstance(block_text, str):
                return block_text
        if isinstance(content_blocks, str):
            return content_blocks
        raise ModelProviderError(
            f"AI provider '{cfg.id}' response missing assistant text content",
            kind=ProviderCallErrorKind.INVALID_SCHEMA,
            provider_id=cfg.id,
        )

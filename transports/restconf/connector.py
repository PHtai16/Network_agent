"""RESTCONF RFC 8040 HTTPS transport implementation."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError, ValidationError
from transports.base import (
    CommandResult,
    ConnectionConfig,
    ConnectionState,
    TransportType,
    run_with_retry,
)


class RestconfTransport:
    """RESTCONF transport using httpx.Client with injectable HTTP transport."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        if config.transport_type != TransportType.RESTCONF or not config.host:
            raise ValidationError("RestconfTransport requires TransportType.RESTCONF and host")
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._http_transport = http_transport
        self._client: httpx.Client | None = None

    @property
    def transport_type(self) -> TransportType:
        """Return TransportType.RESTCONF."""
        return TransportType.RESTCONF

    @property
    def target_key(self) -> str:
        """Return canonical RESTCONF endpoint key."""
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Initialize RESTCONF HTTP client and validate endpoint reachability."""
        del enable_secret
        self.state = ConnectionState.CONNECTING
        scheme = str(self.config.metadata.get("scheme", "https"))
        port = self.config.port or (443 if scheme == "https" else 80)
        base_url = f"{scheme}://{self.config.host}:{port}"
        headers = {
            "Accept": "application/yang-data+json",
            "Content-Type": "application/yang-data+json",
        }
        auth: tuple[str, str] | None = None
        if self.config.username and secret is not None:
            auth = (self.config.username, secret)
        elif secret:
            headers["Authorization"] = f"Bearer {secret}"

        client = httpx.Client(
            base_url=base_url,
            headers=headers,
            auth=auth,
            verify=self.config.verify_tls,
            timeout=self.config.timeout_seconds,
            transport=self._http_transport,
        )
        try:
            self._client = client
            probe_path = str(self.config.metadata.get("probe_path", "/restconf/data"))
            run_with_retry(lambda: self._probe(probe_path), self.config.retry_policy)
            self.state = ConnectionState.CONNECTED
        except Exception:
            client.close()
            self._client = None
            self.state = ConnectionState.ERROR
            raise

    def _probe(self, path: str) -> None:
        assert self._client is not None
        response = self._execute_http("GET", path)
        if response.status_code >= 500:
            raise ConnectionError(
                f"RESTCONF server error {response.status_code} on {self.target_key}"
            )

    def disconnect(self) -> None:
        """Close underlying HTTP client pool."""
        try:
            if self._client is not None:
                self._client.close()
        finally:
            self._client = None
            self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        """Return True if RESTCONF client is active."""
        return self.state == ConnectionState.CONNECTED and self._client is not None

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> CommandResult:
        """Issue a RESTCONF request and map errors cleanly."""
        if not self.is_connected() or self._client is None:
            raise ConnectionError(f"RESTCONF transport {self.target_key} is not connected")
        started = time.perf_counter()
        response = run_with_retry(
            lambda: self._execute_http(method.upper(), path, payload=payload),
            self.config.retry_policy,
        )
        if response.status_code >= 500:
            raise ConnectionError(
                f"RESTCONF {method.upper()} {path} failed with HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise ValidationError(
                f"RESTCONF {method.upper()} {path} rejected with HTTP {response.status_code}: "
                f"{response.text}"
            )
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return CommandResult(
            command=f"{method.upper()} {path}",
            output=response.text,
            success=True,
            exit_code=response.status_code,
            duration_ms=round(elapsed_ms, 2),
            transport_type=TransportType.RESTCONF,
            metadata={"status_code": response.status_code},
        )

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Execute read-only GET request (accepts path or 'GET /path')."""
        del timeout_seconds
        parts = command.strip().split(None, 1)
        if not parts:
            raise ValidationError("RESTCONF path must not be empty")
        if len(parts) == 2 and parts[0].upper() == "GET":
            path = parts[1].strip()
        elif len(parts) == 1:
            path = parts[0]
        else:
            raise ValidationError("Read-only send_command only permits GET requests")
        return self.request("GET", path)

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Execute approved RESTCONF mutation commands ('PATCH /path {json}' etc.)."""
        del timeout_seconds
        if not commands:
            raise ValidationError("commands must not be empty")
        results: list[CommandResult] = []
        for item in commands:
            tokens = item.strip().split(None, 2)
            if len(tokens) < 2 or tokens[0].upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
                raise ValidationError(
                    "RESTCONF config command must follow '<METHOD> <PATH> [<JSON>]'"
                )
            method = tokens[0].upper()
            path = tokens[1]
            payload = json.loads(tokens[2]) if len(tokens) == 3 else None
            results.append(self.request(method, path, payload=payload))
        return results

    def _execute_http(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> httpx.Response:
        assert self._client is not None
        try:
            response = self._client.request(method, path, json=payload)
        except httpx.TimeoutException as exc:
            raise TimeoutError(f"RESTCONF timeout on {method} {path}: {exc}") from exc
        except httpx.HTTPError as exc:
            raise ConnectionError(f"RESTCONF HTTP transport failure: {exc}") from exc
        if response.status_code in {401, 403}:
            raise AuthenticationError(
                f"RESTCONF authentication rejected (HTTP {response.status_code}) on {path}"
            )
        if response.status_code >= 500:
            raise ConnectionError(
                f"RESTCONF {method} {path} failed with HTTP {response.status_code}"
            )
        return response

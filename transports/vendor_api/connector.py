"""Vendor controller / firewall REST API transport implementation."""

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


class VendorApiTransport:
    """HTTPS JSON API transport for firewalls and vendor controllers."""

    def __init__(
        self,
        config: ConnectionConfig,
        *,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        if config.transport_type != TransportType.VENDOR_API or not config.host:
            raise ValidationError("VendorApiTransport requires TransportType.VENDOR_API and host")
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self._http_transport = http_transport
        self._client: httpx.Client | None = None

    @property
    def transport_type(self) -> TransportType:
        """Return TransportType.VENDOR_API."""
        return TransportType.VENDOR_API

    @property
    def target_key(self) -> str:
        """Return canonical vendor API target key."""
        return self.config.target_key

    def connect(
        self,
        *,
        secret: str | None = None,
        enable_secret: str | None = None,
    ) -> None:
        """Initialize HTTPS API session and verify auth/health endpoint."""
        del enable_secret
        self.state = ConnectionState.CONNECTING
        scheme = str(self.config.metadata.get("scheme", "https"))
        port = self.config.port or (443 if scheme == "https" else 80)
        base_url = f"{scheme}://{self.config.host}:{port}"
        auth_header_name = str(self.config.metadata.get("auth_header", "Authorization"))
        headers: dict[str, str] = {"Accept": "application/json"}
        auth: tuple[str, str] | None = None
        if secret:
            if self.config.username and auth_header_name == "Authorization":
                auth = (self.config.username, secret)
            elif auth_header_name == "Authorization":
                headers["Authorization"] = f"Bearer {secret}"
            else:
                headers[auth_header_name] = secret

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
            probe_path = str(
                self.config.metadata.get("probe_path", "/api/v2/monitor/system/status")
            )
            run_with_retry(lambda: self._probe(probe_path), self.config.retry_policy)
            self.state = ConnectionState.CONNECTED
        except Exception:
            client.close()
            self._client = None
            self.state = ConnectionState.ERROR
            raise

    def _probe(self, path: str) -> None:
        response = self._execute_http("GET", path)
        if response.status_code >= 500:
            raise ConnectionError(f"Vendor API returned HTTP {response.status_code} on {path}")

    def disconnect(self) -> None:
        """Close the underlying httpx client."""
        try:
            if self._client is not None:
                self._client.close()
        finally:
            self._client = None
            self.state = ConnectionState.DISCONNECTED

    def is_connected(self) -> bool:
        """Return True if the vendor API client is active."""
        return self.state == ConnectionState.CONNECTED and self._client is not None

    def call_api(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> CommandResult:
        """Execute a typed REST call against the vendor API."""
        if not self.is_connected() or self._client is None:
            raise ConnectionError(f"VendorApiTransport {self.target_key} is not connected")
        started = time.perf_counter()
        response = run_with_retry(
            lambda: self._execute_http(method.upper(), path, payload=payload, params=params),
            self.config.retry_policy,
        )
        if response.status_code >= 500:
            raise ConnectionError(
                f"Vendor API {method.upper()} {path} failed with HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise ValidationError(
                f"Vendor API {method.upper()} {path} rejected with HTTP {response.status_code}"
            )
        elapsed_ms = max((time.perf_counter() - started) * 1000.0, 0.0)
        return CommandResult(
            command=f"{method.upper()} {path}",
            output=response.text,
            success=True,
            exit_code=response.status_code,
            duration_ms=round(elapsed_ms, 2),
            transport_type=TransportType.VENDOR_API,
            metadata={"status_code": response.status_code},
        )

    def send_command(
        self,
        command: str,
        *,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        """Execute read-only GET endpoint call."""
        del timeout_seconds
        parts = command.strip().split(None, 1)
        if not parts:
            raise ValidationError("Vendor API endpoint path must not be empty")
        if len(parts) == 2 and parts[0].upper() == "GET":
            path = parts[1].strip()
        elif len(parts) == 1:
            path = parts[0]
        else:
            raise ValidationError("send_command only allows GET requests")
        return self.call_api("GET", path)

    def send_config_commands(
        self,
        commands: list[str],
        *,
        timeout_seconds: float | None = None,
    ) -> list[CommandResult]:
        """Execute approved vendor API mutation calls ('POST /path {json}')."""
        del timeout_seconds
        if not commands:
            raise ValidationError("commands must not be empty")
        results: list[CommandResult] = []
        for item in commands:
            tokens = item.strip().split(None, 2)
            if len(tokens) < 2 or tokens[0].upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
                raise ValidationError(
                    "Vendor API config command must follow '<METHOD> <PATH> [<JSON>]'"
                )
            method = tokens[0].upper()
            path = tokens[1]
            payload = json.loads(tokens[2]) if len(tokens) == 3 else None
            results.append(self.call_api(method, path, payload=payload))
        return results

    def _execute_http(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        assert self._client is not None
        try:
            response = self._client.request(method, path, json=payload, params=params)
        except httpx.TimeoutException as exc:
            raise TimeoutError(f"Vendor API timeout on {method} {path}: {exc}") from exc
        except httpx.HTTPError as exc:
            raise ConnectionError(f"Vendor API HTTP failure: {exc}") from exc
        if response.status_code in {401, 403}:
            raise AuthenticationError(
                f"Vendor API authentication rejected (HTTP {response.status_code}) on {path}"
            )
        if response.status_code >= 500:
            raise ConnectionError(
                f"Vendor API {method} {path} failed with HTTP {response.status_code}"
            )
        return response

"""Typed Python SDK client for interacting with NEA REST API /api/v1/*."""

from __future__ import annotations

from typing import Any

import httpx


class NEAClientError(RuntimeError):
    """Raised when NEA REST API returns an HTTP error or invalid payload."""

    def __init__(self, status_code: int, message: str, *, payload: Any = None) -> None:
        super().__init__(f"NEA API error {status_code}: {message}")
        self.status_code = status_code
        self.payload = payload


class NEAClient:
    """Synchronous context-managed SDK client bound to NEA Application Services REST API."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8765",
        *,
        api_token: str | None = None,
        timeout_seconds: float = 15.0,
        client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout_seconds,
            transport=transport,
        )
        self._extra_headers = headers if client is not None and api_token else {}

    def __enter__(self) -> NEAClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP client when owned by this SDK instance."""
        if self._owns_client:
            self._client.close()

    def health(self) -> dict[str, Any]:
        """Return NEA Core Runtime health summary."""
        return dict(self._request("GET", "/api/v1/health"))

    def list_projects(
        self,
        *,
        include_archived: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List NEA projects with optional pagination."""
        params: dict[str, Any] = {
            "include_archived": str(include_archived).lower(),
            "offset": offset,
        }
        if limit is not None:
            params["limit"] = limit
        return list(self._request("GET", "/api/v1/projects", params=params))

    def create_project(
        self,
        *,
        name: str,
        description: str = "",
        environment: str = "lab",
    ) -> dict[str, Any]:
        """Create a new isolated Project."""
        return dict(
            self._request(
                "POST",
                "/api/v1/projects",
                json={"name": name, "description": description, "environment": environment},
            )
        )

    def get_project(self, project_id: str) -> dict[str, Any]:
        """Get one Project by ID."""
        return dict(self._request("GET", f"/api/v1/projects/{project_id}"))

    def list_devices(
        self,
        project_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List devices registered/discovered inside ``project_id``."""
        params: dict[str, Any] = {"offset": offset}
        if limit is not None:
            params["limit"] = limit
        return list(self._request("GET", f"/api/v1/projects/{project_id}/devices", params=params))

    def register_device(
        self,
        project_id: str,
        *,
        hostname: str,
        vendor: str,
        model: str = "generic",
        os_version: str = "unknown",
        management_ip: str | None = None,
        role: str = "access",
        discovery_state: str = "Discovered",
    ) -> dict[str, Any]:
        """Register or update a device inside ``project_id``."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/devices",
                json={
                    "hostname": hostname,
                    "vendor": vendor,
                    "model": model,
                    "os_version": os_version,
                    "management_ip": management_ip,
                    "role": role,
                    "discovery_state": discovery_state,
                },
            )
        )

    def import_requirements(
        self,
        project_id: str,
        *,
        filename: str,
        content_text: str,
    ) -> dict[str, Any]:
        """Import plain-text network requirements with automatic redaction."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/requirements/import",
                json={"filename": filename, "content_text": content_text},
            )
        )

    def build_blueprint(self, project_id: str, request_payload: dict[str, Any]) -> dict[str, Any]:
        """Compile a deterministic Expected NetworkBlueprint."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/planning/blueprint",
                json=request_payload,
            )
        )

    def get_topology(self, project_id: str) -> dict[str, Any]:
        """Return Expected/Discovered/Verified topology layers."""
        return dict(self._request("GET", f"/api/v1/projects/{project_id}/topology"))

    def reconcile(self, project_id: str) -> dict[str, Any]:
        """Inspect Expected-vs-Discovered reconciliation drifts."""
        return dict(self._request("GET", f"/api/v1/projects/{project_id}/reconciliation"))

    def render_configuration(
        self,
        project_id: str,
        request_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Render vendor configuration, unified diff, SHA-256, and preflight report."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/configurations/render",
                json=request_payload,
            )
        )

    def list_skills(self) -> list[dict[str, Any]]:
        """List registered NEA Core Skills."""
        return list(self._request("GET", "/api/v1/skills"))

    def start_skill_run(
        self,
        project_id: str,
        skill_id: str,
        *,
        inputs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Start a manifest-validated Core Skill workflow."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/skills/{skill_id}/runs",
                json={"inputs": inputs or {}},
            )
        )

    def list_approvals(self, project_id: str) -> list[dict[str, Any]]:
        """List L0-L3 approval tickets inside a project."""
        return list(self._request("GET", f"/api/v1/projects/{project_id}/approvals"))

    def execute_deployment(
        self,
        project_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute an approved deployment plan (blocked without valid approval token)."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/deployments",
                json=payload,
            )
        )

    def run_validation(
        self,
        project_id: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute 6-group Validation Engine checks."""
        body = payload or {"project_id": project_id, "offline_only": True}
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/validations/run",
                json=body,
            )
        )

    def check_rollback_eligibility(
        self,
        project_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Evaluate safe rollback readiness or generate Manual Recovery Guide."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/recovery/eligibility",
                json=payload,
            )
        )

    def export_documentation(self, project_id: str, *, export_format: str) -> dict[str, Any]:
        """Generate a secret-free handover export in docx/pdf/xlsx/csv/svg/png/json."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/documentation/export",
                json={"format": export_format},
            )
        )

    def send_chat_message(self, project_id: str, *, content: str) -> dict[str, Any]:
        """Send a prompt to Native AI Chat / Deterministic Router."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/projects/{project_id}/chat/messages",
                json={"content": content},
            )
        )

    def list_knowledge(self, **filters: Any) -> list[dict[str, Any]]:
        """Query knowledge base entries with optional skill/vendor/status filters."""
        params = {k: v for k, v in filters.items() if v is not None}
        return list(self._request("GET", "/api/v1/knowledge", params=params))

    def list_vendor_docs(self) -> list[dict[str, Any]]:
        """List all 8 curated official vendor CLI reference packs."""
        return list(self._request("GET", "/api/v1/vendor-docs"))

    def get_vendor_doc(self, vendor: str) -> dict[str, Any]:
        """Return full sanitized official CLI reference pack for one vendor."""
        return dict(self._request("GET", f"/api/v1/vendor-docs/{vendor}"))

    def search_vendor_docs(self, **filters: Any) -> list[dict[str, Any]]:
        """Search vendor CLI reference topics by vendor, category, os_family, or query."""
        params = {k: v for k, v in filters.items() if v is not None}
        return list(self._request("GET", "/api/v1/vendor-docs/search", params=params))

    def ingest_vendor_docs(
        self,
        *,
        vendors: list[str] | None = None,
        actor: str = "sdk_client",
    ) -> dict[str, Any]:
        """Sequentially ingest curated vendor CLI packs into KnowledgeBase (OBSERVED)."""
        payload: dict[str, Any] = {"actor": actor}
        if vendors is not None:
            payload["vendors"] = vendors
        return dict(self._request("POST", "/api/v1/vendor-docs/ingest", json=payload))

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        resp = self._client.request(
            method,
            path,
            params=params,
            json=json,
            headers=self._extra_headers or None,
        )
        if resp.status_code >= 400:
            detail: Any = resp.text
            msg = resp.text
            try:
                detail = resp.json()
                if isinstance(detail, dict):
                    msg = str(detail.get("message") or detail.get("detail") or msg)
            except ValueError:
                pass
            raise NEAClientError(resp.status_code, msg, payload=detail)
        return resp.json()

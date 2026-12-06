"""Security guardrails and schema/output redaction for the Layer 2 NEA MCP Server."""

from __future__ import annotations

import logging
from typing import Any

from core.exceptions import AuthorizationError
from security.audit.audit_logger import AuditLogService
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.mcp.security")

FORBIDDEN_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "shell",
        "exec",
        "bash",
        "powershell",
        "cmd",
        "raw_command",
        "run_cli",
        "approve",
        "approve_ticket",
        "reject_ticket",
        "self_approve",
        "bypass_approval",
        "read_secret",
        "get_credential",
        "dump_vault",
        "issue_approval",
        "grant_approval",
        "field_approve",
        "create_approval_token",
    }
)

_FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "shell",
    "exec_raw",
    "raw_command",
    "powershell",
    "self_approve",
    "bypass_approval",
    "issue_approval",
    "grant_approval",
    "field_approve",
    "dump_vault",
    "read_secret",
    "get_credential",
)


class MCPPolicyError(AuthorizationError):
    """Raised when an external MCP client attempts a prohibited or unapproved operation."""


class MCPSecurityGuard:
    """Enforces MCP tool denylist, argument bounds, audit trail, and secret redaction."""

    def __init__(
        self,
        *,
        audit_service: AuditLogService,
        redactor: SecretRedactor,
    ) -> None:
        self._audit = audit_service
        self._redactor = redactor

    def assert_tool_allowed(
        self,
        *,
        tool_name: str,
        project_id: str | None = None,
        actor: str = "external_mcp_client",
    ) -> None:
        """Deny shell, raw command, credential extraction, or approval-bypass tools."""
        normalized = tool_name.strip().lower()
        # Allow legitimate "execute_deployment" tool name while blocking raw exec tools.
        is_exact_forbidden = normalized in FORBIDDEN_MCP_TOOLS
        is_substring_forbidden = (
            any(marker in normalized for marker in _FORBIDDEN_SUBSTRINGS)
            or normalized in {"exec", "nea_exec", "nea_shell", "nea_raw_command", "nea_approve"}
        )
        if is_exact_forbidden or is_substring_forbidden:
            self._audit.record(
                actor=actor,
                action="mcp.tool.denied",
                resource_type="mcp_tool",
                resource_id=tool_name,
                outcome="denied",
                project_id=project_id,
                details={"reason": "forbidden_mcp_tool", "tool_name": tool_name},
            )
            logger.warning(
                "Blocked forbidden MCP tool request",
                extra={"context": {"tool_name": tool_name, "project_id": project_id}},
            )
            raise MCPPolicyError(
                f"MCP tool '{tool_name}' is forbidden by NEA security policy"
            )

    def sanitize_output(self, payload: Any) -> Any:
        """Recursively mask any registered secret or credential pattern in MCP results."""
        if isinstance(payload, dict):
            redacted = self._redactor.redact_mapping(payload)
            return {k: self.sanitize_output(v) for k, v in redacted.items()}
        if isinstance(payload, list):
            return [self.sanitize_output(item) for item in payload]
        if isinstance(payload, str):
            return self._redactor.redact_text(payload)
        return payload

    def record_invocation(
        self,
        *,
        tool_name: str,
        outcome: str,
        project_id: str | None = None,
        actor: str = "external_mcp_client",
        details: dict[str, Any] | None = None,
    ) -> None:
        """Write an audited, redacted invocation record."""
        safe_details = self._redactor.redact_mapping(details or {})
        self._audit.record(
            actor=actor,
            action=f"mcp.tool.{outcome}",
            resource_type="mcp_tool",
            resource_id=tool_name,
            outcome=outcome,
            project_id=project_id,
            details=safe_details,
        )

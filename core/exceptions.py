"""Standardized exception hierarchy for Network Engineer Agent."""

from __future__ import annotations

from typing import Any


class NEAError(Exception):
    """Base exception for all NEA domain and infrastructure errors.

    Attributes:
        code: Stable machine-readable error code.
        message: Human-readable error summary without sensitive secrets.
        details: Optional non-sensitive structured context.
    """

    default_code: str = "NEA_INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code or self.default_code
        self.message = message
        self.details = dict(details) if details is not None else {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize error into a safe structured dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "details": self.details,
        }


class ValidationError(NEAError):
    """Raised when input payloads, schemas, or contracts fail validation."""

    default_code = "VALIDATION_ERROR"


class AuthenticationError(NEAError):
    """Raised when API or device authentication fails."""

    default_code = "AUTHENTICATION_ERROR"


class AuthorizationError(NEAError):
    """Raised when an actor or client lacks permission for an action."""

    default_code = "AUTHORIZATION_ERROR"


class ApprovalRequiredError(AuthorizationError):
    """Raised when an action requires L1, L2, or L3 human approval."""

    default_code = "APPROVAL_REQUIRED"


class ApprovalInvalidatedError(AuthorizationError):
    """Raised when a previously granted approval token no longer matches diff/version."""

    default_code = "APPROVAL_INVALIDATED"


class ConnectionError(NEAError):  # noqa: A001
    """Raised when transport connection to a device or service fails."""

    default_code = "CONNECTION_ERROR"


class TimeoutError(NEAError):  # noqa: A001
    """Raised when command execution, discovery, or API operation times out."""

    default_code = "TIMEOUT_ERROR"


class DeviceError(NEAError):
    """Raised when a device returns an execution or capability error."""

    default_code = "DEVICE_ERROR"


class ConfigurationError(NEAError):
    """Raised when configuration rendering, diffing, or syntax checks fail."""

    default_code = "CONFIGURATION_ERROR"


class DatabaseError(NEAError):
    """Raised when persistence, transaction, or migration operations fail."""

    default_code = "DATABASE_ERROR"


class NotFoundError(NEAError):
    """Raised when a requested project, device, workflow, or skill is missing."""

    default_code = "NOT_FOUND"


class ConflictError(NEAError):
    """Raised on duplicate identifiers, state transitions, or resource locks."""

    default_code = "CONFLICT_ERROR"

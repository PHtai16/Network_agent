"""Generic Driver SDK base contract strictly separated from Configuration Engine."""

from __future__ import annotations

import hashlib
import logging
from abc import ABC, abstractmethod
from typing import Any

from core.exceptions import ApprovalRequiredError, DeviceError, ValidationError
from drivers.base.models import (
    ConfigBackupArtifact,
    DeviceCapabilityProfile,
    DeviceIdentity,
    DiscoveredInterface,
    DiscoveredNeighbor,
    DiscoveredVlan,
    DriverOperation,
    NormalizedDeviceFacts,
    StateVerificationReport,
    SyntaxValidationResult,
)
from transports.base import CommandResult, ConnectionConfig, DeviceTransport
from transports.session_manager.manager import ConnectionSessionManager, ManagedSessionInfo

logger = logging.getLogger(__name__)


class BaseDeviceDriver(ABC):
    """Abstract Generic Driver SDK defining 13 normalized atomic device operations.

    By architectural rule, drivers NEVER generate configuration from Blueprints
    and NEVER enforce business policy or bypass ConnectionSessionManager approvals.
    """

    vendor: str = "generic"

    def __init__(
        self,
        *,
        session_manager: ConnectionSessionManager,
        capability_profile: DeviceCapabilityProfile,
    ) -> None:
        self._session_manager = session_manager
        self._capability_profile = capability_profile

    @property
    def capability_profile(self) -> DeviceCapabilityProfile:
        """Return declared capability matrix profile for this driver."""
        return self._capability_profile

    def ensure_operation_supported(self, operation: DriverOperation) -> None:
        """Guard operations against the declared capability matrix."""
        if operation in self._capability_profile.unsupported_operations:
            raise DeviceError(
                f"Operation '{operation.value}' is explicitly unsupported on "
                f"{self._capability_profile.vendor} ({self._capability_profile.model_pattern})"
            )
        if (
            self._capability_profile.supported_operations
            and operation not in self._capability_profile.supported_operations
        ):
            raise DeviceError(
                f"Operation '{operation.value}' is not enabled in capabilities for "
                f"{self._capability_profile.vendor}"
            )

    def connect(
        self,
        *,
        device_id: str,
        config: ConnectionConfig,
        project_id: str | None = None,
        secret: str | None = None,
        enable_secret: str | None = None,
        transport: DeviceTransport | None = None,
    ) -> ManagedSessionInfo:
        """Open a managed transport session for this device."""
        if config.transport_type not in self._capability_profile.supported_protocols:
            raise DeviceError(
                f"Protocol '{config.transport_type.value}' not declared supported for "
                f"vendor '{self.vendor}'"
            )
        return self._session_manager.open_session(
            device_id=device_id,
            project_id=project_id,
            config=config,
            secret=secret,
            enable_secret=enable_secret,
            transport=transport,
        )

    def disconnect(self, session_id: str) -> ManagedSessionInfo:
        """Close the active managed session cleanly."""
        return self._session_manager.close_session(session_id)

    def _run_read(self, session_id: str, command: str) -> CommandResult:
        """Execute a read-only diagnostic command through ConnectionSessionManager."""
        return self._session_manager.execute(session_id, command)

    @abstractmethod
    def identify_device(self, session_id: str) -> DeviceIdentity:
        """Detect vendor, model, OS version, and classification confidence."""

    @abstractmethod
    def collect_facts(self, session_id: str) -> NormalizedDeviceFacts:
        """Collect normalized hostname, model, OS version, serial, and mgmt IP."""

    @abstractmethod
    def discover_interfaces(self, session_id: str) -> list[DiscoveredInterface]:
        """Collect normalized interface inventory and operational state."""

    @abstractmethod
    def discover_vlans(self, session_id: str) -> list[DiscoveredVlan]:
        """Collect normalized VLAN table when supported by device capabilities."""

    @abstractmethod
    def discover_neighbors(self, session_id: str) -> list[DiscoveredNeighbor]:
        """Collect CDP/LLDP/neighbor discovery tuples with source evidence."""

    @abstractmethod
    def get_running_config(self, session_id: str) -> str:
        """Retrieve sanitized active running configuration text."""

    @abstractmethod
    def validate_vendor_syntax(self, config_lines: list[str]) -> SyntaxValidationResult:
        """Validate candidate configuration lines against vendor-specific syntax rules."""

    def backup_config(self, session_id: str) -> ConfigBackupArtifact:
        """Capture running configuration snapshot and compute SHA-256 digest."""
        self.ensure_operation_supported(DriverOperation.BACKUP_CONFIG)
        session = self._session_manager.get_session(session_id)
        running_cfg = self.get_running_config(session_id)
        raw_bytes = running_cfg.encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        return ConfigBackupArtifact(
            device_id=session.device_id,
            vendor=self.vendor,
            sha256=digest,
            size_bytes=len(raw_bytes),
            content=running_cfg,
        )

    def apply_config(
        self,
        session_id: str,
        config_lines: list[str],
        *,
        approval_token_id: str | None,
    ) -> list[CommandResult]:
        """Execute approved configuration commands with vendor syntax precheck."""
        self.ensure_operation_supported(DriverOperation.APPLY_CONFIG)
        if not approval_token_id or not approval_token_id.strip():
            raise ApprovalRequiredError(
                "Driver apply_config requires an approved approval_token_id"
            )
        syntax = self.validate_vendor_syntax(config_lines)
        if not syntax.valid:
            raise ValidationError(
                f"Vendor syntax check rejected config for {self.vendor}: "
                + "; ".join(syntax.errors)
            )
        prepared_lines = self._wrap_config_commands(config_lines)
        results = self._session_manager.execute_config(
            session_id,
            prepared_lines,
            approval_token_id=approval_token_id,
        )
        self._post_apply_save(session_id, approval_token_id=approval_token_id)
        return results

    def _wrap_config_commands(self, config_lines: list[str]) -> list[str]:
        """Allow vendor driver to wrap config lines if CLI requires mode entry."""
        return [line.strip() for line in config_lines if line.strip()]

    def _post_apply_save(self, session_id: str, *, approval_token_id: str) -> None:
        """Optional hook for writing startup-config after approved apply_config."""
        del session_id, approval_token_id

    @abstractmethod
    def verify_state(
        self,
        session_id: str,
        *,
        expectations: dict[str, Any] | None = None,
    ) -> StateVerificationReport:
        """Run normalized post-change verification probes."""

    def restore_config(
        self,
        session_id: str,
        backup_content: str,
        *,
        approval_token_id: str | None,
    ) -> list[CommandResult]:
        """Restore configuration lines cleanly through the approval gate."""
        self.ensure_operation_supported(DriverOperation.RESTORE_CONFIG)
        if not approval_token_id or not approval_token_id.strip():
            raise ApprovalRequiredError(
                "Driver restore_config requires an approved approval_token_id"
            )
        lines = [line.strip() for line in backup_content.splitlines() if line.strip()]
        if not lines:
            raise ValidationError("backup_content contains no executable lines to restore")
        return self._session_manager.execute_config(
            session_id,
            self._wrap_config_commands(lines),
            approval_token_id=approval_token_id,
        )

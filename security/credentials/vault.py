"""Encrypted local Credential Vault abstraction with Windows keyring integration."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

import keyring
from keyring.errors import KeyringError, PasswordDeleteError
from pydantic import BaseModel, Field, SecretStr, field_validator

from core.exceptions import DatabaseError, NotFoundError
from security.redaction.redactor import SecretRedactor

logger = logging.getLogger("nea.security.vault")


class CredentialReference(BaseModel):
    """Non-sensitive metadata pointing to an entry stored in the vault."""

    vault_key: str = Field(min_length=3, max_length=255)
    scope: str = Field(min_length=2, max_length=64)
    username_hint: str | None = Field(default=None, max_length=128)
    project_id: str | None = Field(default=None, max_length=64)
    device_id: str | None = Field(default=None, max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CredentialStoreRequest(BaseModel):
    """Validated payload for storing or rotating a secret in the vault."""

    vault_key: str = Field(min_length=3, max_length=255)
    scope: str = Field(min_length=2, max_length=64)
    secret_value: SecretStr
    username_hint: str | None = Field(default=None, max_length=128)
    project_id: str | None = Field(default=None, max_length=64)
    device_id: str | None = Field(default=None, max_length=64)

    @field_validator("vault_key")
    @classmethod
    def validate_vault_key(cls, value: str) -> str:
        """Disallow whitespace or path traversal characters in vault keys."""
        cleaned = value.strip()
        if any(ch in cleaned for ch in (" ", "/", "\\", "..")):
            raise ValueError("vault_key must not contain spaces or path separators")
        return cleaned

    @field_validator("secret_value")
    @classmethod
    def validate_secret_non_empty(cls, value: SecretStr) -> SecretStr:
        """Reject blank secret values."""
        if not value.get_secret_value():
            raise ValueError("secret_value must not be empty")
        return value


class CredentialAuditEvent(BaseModel):
    """Safe audit event emitted on vault mutations or reads."""

    action: str
    vault_key: str
    scope: str | None = None
    project_id: str | None = None
    device_id: str | None = None
    outcome: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CredentialBackend(Protocol):
    """Backend protocol for storing and retrieving encrypted credentials."""

    def set_secret(self, service_name: str, key: str, value: str) -> None:
        """Persist a secret value under ``service_name`` and ``key``."""

    def get_secret(self, service_name: str, key: str) -> str | None:
        """Return stored secret or ``None`` if absent."""

    def delete_secret(self, service_name: str, key: str) -> None:
        """Delete stored secret if present."""


class WindowsKeyringBackend:
    """Credential backend backed by ``keyring`` (Windows Credential Manager on Windows)."""

    def set_secret(self, service_name: str, key: str, value: str) -> None:
        """Store secret in the OS keyring."""
        try:
            keyring.set_password(service_name, key, value)
        except KeyringError as exc:
            raise DatabaseError(f"Failed to store credential '{key}' in keyring") from exc

    def get_secret(self, service_name: str, key: str) -> str | None:
        """Retrieve secret from the OS keyring."""
        try:
            return keyring.get_password(service_name, key)
        except KeyringError as exc:
            raise DatabaseError(f"Failed to read credential '{key}' from keyring") from exc

    def delete_secret(self, service_name: str, key: str) -> None:
        """Remove secret from the OS keyring."""
        try:
            keyring.delete_password(service_name, key)
        except PasswordDeleteError as exc:
            raise NotFoundError(f"Credential '{key}' not found in vault") from exc
        except KeyringError as exc:
            raise DatabaseError(f"Failed to delete credential '{key}' from keyring") from exc


class InMemoryCredentialBackend:
    """Thread-safe in-memory vault backend for isolated unit and integration tests."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}
        self._lock = threading.Lock()

    def set_secret(self, service_name: str, key: str, value: str) -> None:
        """Store secret in memory."""
        with self._lock:
            self._store[(service_name, key)] = value

    def get_secret(self, service_name: str, key: str) -> str | None:
        """Retrieve secret from memory."""
        with self._lock:
            return self._store.get((service_name, key))

    def delete_secret(self, service_name: str, key: str) -> None:
        """Delete secret from memory or raise ``NotFoundError``."""
        with self._lock:
            if (service_name, key) not in self._store:
                raise NotFoundError(f"Credential '{key}' not found in vault")
            del self._store[(service_name, key)]


class CredentialVaultService:
    """High-level vault service enforcing redaction and non-secret audit events."""

    def __init__(
        self,
        *,
        service_name: str = "nea-local-vault",
        backend: CredentialBackend | None = None,
        redactor: SecretRedactor | None = None,
        audit_callback: Callable[[CredentialAuditEvent], None] | None = None,
    ) -> None:
        self._service_name = service_name
        self._backend: CredentialBackend = backend or WindowsKeyringBackend()
        self._redactor = redactor
        self._audit_callback = audit_callback

    def store_credential(self, request: CredentialStoreRequest) -> CredentialReference:
        """Store or update a credential without logging or returning raw secret text."""
        secret_text = request.secret_value.get_secret_value()
        self._backend.set_secret(self._service_name, request.vault_key, secret_text)
        if self._redactor is not None:
            self._redactor.register_secret(secret_text)

        self._emit_audit(
            CredentialAuditEvent(
                action="credential.store",
                vault_key=request.vault_key,
                scope=request.scope,
                project_id=request.project_id,
                device_id=request.device_id,
                outcome="success",
            )
        )
        logger.info(
            "Stored credential reference",
            extra={"context": {"vault_key": request.vault_key, "scope": request.scope}},
        )
        return CredentialReference(
            vault_key=request.vault_key,
            scope=request.scope,
            username_hint=request.username_hint,
            project_id=request.project_id,
            device_id=request.device_id,
        )

    def retrieve_secret(self, vault_key: str) -> str:
        """Retrieve a secret string by vault key or raise ``NotFoundError``."""
        secret_text = self._backend.get_secret(self._service_name, vault_key)
        if secret_text is None:
            self._emit_audit(
                CredentialAuditEvent(
                    action="credential.retrieve",
                    vault_key=vault_key,
                    outcome="not_found",
                )
            )
            raise NotFoundError(f"Credential '{vault_key}' does not exist in vault")

        if self._redactor is not None:
            self._redactor.register_secret(secret_text)

        self._emit_audit(
            CredentialAuditEvent(
                action="credential.retrieve",
                vault_key=vault_key,
                outcome="success",
            )
        )
        return secret_text

    def revoke_credential(self, vault_key: str) -> None:
        """Revoke and delete a stored credential."""
        existing = self._backend.get_secret(self._service_name, vault_key)
        self._backend.delete_secret(self._service_name, vault_key)
        if self._redactor is not None and existing is not None:
            self._redactor.unregister_secret(existing)

        self._emit_audit(
            CredentialAuditEvent(
                action="credential.revoke",
                vault_key=vault_key,
                outcome="success",
            )
        )
        logger.info("Revoked credential reference", extra={"context": {"vault_key": vault_key}})

    def exists(self, vault_key: str) -> bool:
        """Check whether a credential key currently exists in the vault."""
        return self._backend.get_secret(self._service_name, vault_key) is not None

    def _emit_audit(self, event: CredentialAuditEvent) -> None:
        if self._audit_callback is not None:
            self._audit_callback(event)

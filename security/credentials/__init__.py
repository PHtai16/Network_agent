"""Credential Vault package backed by Windows Credential Manager."""

from security.credentials.vault import (
    CredentialAuditEvent,
    CredentialBackend,
    CredentialReference,
    CredentialStoreRequest,
    CredentialVaultService,
    InMemoryCredentialBackend,
    WindowsKeyringBackend,
)

__all__ = [
    "CredentialAuditEvent",
    "CredentialBackend",
    "CredentialReference",
    "CredentialStoreRequest",
    "CredentialVaultService",
    "InMemoryCredentialBackend",
    "WindowsKeyringBackend",
]

"""Secret redaction engine for device configs, logs, transcripts, and exports."""

from __future__ import annotations

import re
import threading
from re import Pattern
from typing import Any

REDACTED_TOKEN = "[REDACTED]"  # noqa: S105

_DEFAULT_PATTERNS: tuple[tuple[Pattern[str], str], ...] = (
    # Cisco IOS / NX-OS secrets and passwords
    (
        re.compile(r"(?im)^(\s*enable\s+(?:secret|password)(?:\s+\d+)?\s+)\S+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(
            r"(?im)^(\s*username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)(?:\s+\d+)?\s+)\S+"
        ),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?im)^(\s*snmp-server\s+community\s+)\S+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?im)^(\s*(?:password|secret)\s+(?:\d+\s+)?)\S+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(
            r"(?im)^(\s*ppp\s+(?:pap\s+sent-username\s+\S+\s+password|chap\s+password)(?:\s+\d+)?\s+)\S+"
        ),
        rf"\1{REDACTED_TOKEN}",
    ),
    # MikroTik RouterOS / FortiGate CLI secrets
    (
        re.compile(r"(?i)(\b(?:password|secret|psksecret|passphrase|pre-shared-key)\s*=\s*)\"[^\"]*\""),
        rf'\1"{REDACTED_TOKEN}"',
    ),
    (
        re.compile(r"(?i)(\b(?:password|secret|psksecret|passphrase|pre-shared-key)\s*=\s*)(\S+)"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?im)^(\s*set\s+(?:password|passwd|psksecret|secret|auth-key|enc-key)\s+)\S+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    # Generic key/value pairs, URLs with embedded credentials, bearer tokens, and PEM keys
    (
        re.compile(
            r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['\"]?)([^\s'\",;]+)"
        ),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[^\s\"']+"),
        rf"\1{REDACTED_TOKEN}",
    ),
    (
        re.compile(r"(?i)(https?://[^:\s/@]+:)([^@\s/]+)(@)"),
        rf"\1{REDACTED_TOKEN}\3",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        REDACTED_TOKEN,
    ),
)

_SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "auth_token",
    "private_key",
    "passphrase",
    "psk",
    "pppoe_pass",
    "community",
    "credential",
)


class SecretRedactor:
    """Thread-safe redactor masking known secret values and vendor CLI patterns."""

    def __init__(self, extra_patterns: tuple[tuple[Pattern[str], str], ...] = ()) -> None:
        self._patterns: tuple[tuple[Pattern[str], str], ...] = _DEFAULT_PATTERNS + extra_patterns
        self._registered_secrets: set[str] = set()
        self._lock = threading.Lock()

    def register_secret(self, secret: str | None) -> None:
        """Register a literal secret value for exact masking in all outputs."""
        if not secret or len(secret) < 3:
            return
        with self._lock:
            self._registered_secrets.add(secret)

    def unregister_secret(self, secret: str | None) -> None:
        """Remove a registered secret literal when no longer needed."""
        if not secret:
            return
        with self._lock:
            self._registered_secrets.discard(secret)

    def contains_registered_secret(self, text: str) -> bool:
        """Return True if any registered secret literal appears in text."""
        if not text:
            return False
        with self._lock:
            return any(secret in text for secret in self._registered_secrets)

    def contains_registered_secret_bytes(self, data: bytes) -> bool:
        """Return True if any UTF-8 encoded registered secret appears in raw bytes."""
        if not data:
            return False
        with self._lock:
            return any(
                secret.encode("utf-8") in data for secret in self._registered_secrets
            )

    def redact_text(self, text: str) -> str:
        """Mask registered secrets and regex-matched sensitive patterns in text."""
        if not text:
            return text

        masked = text
        with self._lock:
            literals = sorted(self._registered_secrets, key=len, reverse=True)

        for secret in literals:
            if secret in masked:
                masked = masked.replace(secret, REDACTED_TOKEN)

        for pattern, replacement in self._patterns:
            masked = pattern.sub(replacement, masked)

        return masked

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively mask sensitive keys and strings inside a mapping."""
        return {
            key: self._redact_value(key=key, value=value)
            for key, value in data.items()
        }

    def _redact_value(self, *, key: str, value: Any) -> Any:
        normalized_key = key.lower()
        if (
            any(marker in normalized_key for marker in _SENSITIVE_KEY_MARKERS)
            and not normalized_key.endswith("_hint")
            and not normalized_key.endswith("_id")
            and not normalized_key.endswith("_key_name")
            and not normalized_key.endswith("_vault_key")
            and value is not None
        ):
            if isinstance(value, dict):
                return {k: REDACTED_TOKEN for k in value}
            return REDACTED_TOKEN

        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            return [
                self._redact_value(key=key, value=item)
                if isinstance(item, (dict, list, str))
                else item
                for item in value
            ]
        return value


def redact_text(text: str, redactor: SecretRedactor | None = None) -> str:
    """Convenience helper to mask sensitive text with a default or supplied redactor."""
    engine = redactor or SecretRedactor()
    return engine.redact_text(text)


def redact_mapping(data: dict[str, Any], redactor: SecretRedactor | None = None) -> dict[str, Any]:
    """Convenience helper to mask sensitive dictionary values recursively."""
    engine = redactor or SecretRedactor()
    return engine.redact_mapping(data)

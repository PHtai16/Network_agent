"""Structured JSON logging with correlation IDs and automatic secret redaction."""

from __future__ import annotations

import contextvars
import json
import logging
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from configs.settings import NEASettings
from security.redaction.redactor import SecretRedactor

correlation_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "nea_correlation_id",
    default="no-correlation-id",
)


@contextmanager
def correlation_context(correlation_id: str | None = None) -> Iterator[str]:
    """Bind a correlation ID for the duration of a context block."""
    cid = correlation_id or uuid.uuid4().hex
    token = correlation_id_ctx.set(cid)
    try:
        yield cid
    finally:
        correlation_id_ctx.reset(token)


class RedactingJsonFormatter(logging.Formatter):
    """JSON log formatter that strips secrets before writing any record."""

    def __init__(self, redactor: SecretRedactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or SecretRedactor()

    def format(self, record: logging.LogRecord) -> str:
        """Render a log record as redacted single-line JSON."""
        raw_message = record.getMessage()
        safe_message = self._redactor.redact_text(raw_message)

        extra_context = getattr(record, "context", None)
        safe_context: dict[str, Any] = {}
        if isinstance(extra_context, dict):
            safe_context = self._redactor.redact_mapping(extra_context)

        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": getattr(record, "correlation_id", correlation_id_ctx.get()),
            "message": safe_message,
        }
        if safe_context:
            payload["context"] = safe_context
        if record.exc_info:
            payload["exception"] = self._redactor.redact_text(
                self.formatException(record.exc_info)
            )

        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    settings: NEASettings,
    *,
    redactor: SecretRedactor | None = None,
    logger_name: str = "nea",
    log_filename: str = "nea.log",
    enable_console: bool = True,
) -> logging.Logger:
    """Configure a structured rotating logger bound to runtime log settings.

    Args:
        settings: Runtime settings supplying log directory, level, and rotation limits.
        redactor: Optional shared ``SecretRedactor`` instance.
        logger_name: Target logger namespace.
        log_filename: Log filename created inside ``settings.logs_dir``.
        enable_console: Whether to attach a ``StreamHandler``.

    Returns:
        Configured ``logging.Logger`` instance.
    """
    settings.ensure_runtime_dirs()
    formatter = RedactingJsonFormatter(redactor=redactor)

    logger = logging.getLogger(logger_name)
    logger.setLevel(getattr(logging, settings.log_level))
    logger.propagate = False

    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    log_path: Path = settings.logs_dir / log_filename
    file_handler = RotatingFileHandler(
        filename=log_path,
        maxBytes=settings.log_max_bytes,
        backupCount=settings.log_backup_count,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if enable_console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    return logger

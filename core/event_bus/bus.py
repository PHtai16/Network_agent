"""Thread-safe Event Bus scrubbing sensitive data prior to WebSocket emission."""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections import deque
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from security.redaction.redactor import SecretRedactor


class EventSeverity(StrEnum):
    """Severity levels attached to NEA live events."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class LiveEvent(BaseModel):
    """Normalized live status event streamed to GUI and WebSocket clients."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    project_id: str | None = None
    workflow_id: str | None = None
    task_id: str | None = None
    device_id: str | None = None
    event_type: str
    severity: EventSeverity = EventSeverity.INFO
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EventBus:
    """In-memory pub/sub Event Bus supporting both sync publishers and async WebSockets."""

    def __init__(self, *, redactor: SecretRedactor, history_limit: int = 200) -> None:
        self._redactor = redactor
        self._lock = threading.RLock()
        self._history: deque[LiveEvent] = deque(maxlen=history_limit)
        self._subscribers: list[
            tuple[asyncio.AbstractEventLoop | None, asyncio.Queue[LiveEvent]]
        ] = []

    def publish(self, event: LiveEvent) -> LiveEvent:
        """Redact sensitive strings from payload and fan out event to subscribers."""
        clean_payload = self._redactor.redact_mapping(event.payload)
        sanitized = event.model_copy(update={"payload": clean_payload})
        with self._lock:
            self._history.append(sanitized)
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(self._safe_put, queue, sanitized)
            else:
                self._safe_put(queue, sanitized)
        return sanitized

    def subscribe(
        self,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> asyncio.Queue[LiveEvent]:
        """Create and register a subscriber queue."""
        queue: asyncio.Queue[LiveEvent] = asyncio.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append((loop, queue))
        return queue

    def unsubscribe(self, queue: asyncio.Queue[LiveEvent]) -> None:
        """Detach subscriber queue cleanly."""
        with self._lock:
            self._subscribers = [
                (lp, q) for lp, q in self._subscribers if q is not queue
            ]

    def recent_events(self, *, project_id: str | None = None, limit: int = 50) -> list[LiveEvent]:
        """Return recent redacted live events, optionally scoped to ``project_id``."""
        with self._lock:
            items = list(self._history)
        if project_id is not None:
            items = [item for item in items if item.project_id == project_id]
        return items[-limit:]

    @staticmethod
    def _safe_put(queue: asyncio.Queue[LiveEvent], event: LiveEvent) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

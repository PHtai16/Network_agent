"""Dependency Graph (DAG) for ordered deployment and automatic failure blocking."""

from __future__ import annotations

import json
import uuid
from collections import deque

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from core.exceptions import ValidationError
from core.workflow.engine import WorkflowStatus
from database.models.entities import WorkflowTaskModel
from database.session import session_scope


class DependencyTaskNode(BaseModel):
    """Individual deployment/workflow step node with upstream dependencies."""

    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_id: str | None = None
    name: str
    depends_on: list[str] = Field(default_factory=list)
    idempotency_key: str
    status: WorkflowStatus = WorkflowStatus.PENDING
    error_message: str | None = None


class DependencyGraph:
    """Directed acyclic task graph automatically blocking dependents on upstream failure."""

    def __init__(self, tasks: list[DependencyTaskNode]) -> None:
        self._nodes: dict[str, DependencyTaskNode] = {}
        for task in tasks:
            if task.task_id in self._nodes:
                raise ValidationError(f"Duplicate task_id in DependencyGraph: {task.task_id}")
            self._nodes[task.task_id] = task
        for task in tasks:
            for dep in task.depends_on:
                if dep not in self._nodes:
                    raise ValidationError(
                        f"Task '{task.task_id}' depends on unknown task '{dep}'"
                    )
        self._order = self._compute_topological_order()

    def _compute_topological_order(self) -> list[str]:
        in_degree: dict[str, int] = {tid: len(node.depends_on) for tid, node in self._nodes.items()}
        dependents: dict[str, list[str]] = {tid: [] for tid in self._nodes}
        for tid, node in self._nodes.items():
            for dep in node.depends_on:
                dependents[dep].append(tid)

        queue: deque[str] = deque(tid for tid, deg in in_degree.items() if deg == 0)
        order: list[str] = []
        while queue:
            current = queue.popleft()
            order.append(current)
            for nxt in dependents[current]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    queue.append(nxt)

        if len(order) != len(self._nodes):
            raise ValidationError("Cycle detected in workflow DependencyGraph")
        return order

    def topological_order(self) -> list[DependencyTaskNode]:
        """Return tasks ordered so every dependency precedes its dependents."""
        return [self._nodes[tid] for tid in self._order]

    def get_task(self, task_id: str) -> DependencyTaskNode:
        """Return a task node by ID."""
        return self._nodes[task_id]

    def mark_running(self, task_id: str) -> None:
        """Mark a task currently executing."""
        self._nodes[task_id].status = WorkflowStatus.RUNNING

    def mark_completed(self, task_id: str) -> None:
        """Mark a task completed cleanly."""
        self._nodes[task_id].status = WorkflowStatus.COMPLETED

    def mark_failed(self, task_id: str, error_message: str) -> list[str]:
        """Mark a task FAILED and automatically cascade BLOCKED to all transitive dependents."""
        self._nodes[task_id].status = WorkflowStatus.FAILED
        self._nodes[task_id].error_message = error_message

        blocked_ids: list[str] = []
        queue: deque[str] = deque([task_id])
        seen: set[str] = {task_id}
        while queue:
            cur = queue.popleft()
            for candidate in self._nodes.values():
                if cur in candidate.depends_on and candidate.task_id not in seen:
                    seen.add(candidate.task_id)
                    if candidate.status == WorkflowStatus.PENDING:
                        candidate.status = WorkflowStatus.BLOCKED
                        candidate.error_message = (
                            f"Blocked because upstream dependency '{task_id}' failed."
                        )
                        blocked_ids.append(candidate.task_id)
                    queue.append(candidate.task_id)
        return blocked_ids

    def persist_tasks(
        self,
        session_factory: sessionmaker[Session],
        *,
        workflow_id: str,
    ) -> None:
        """Persist ordered dependency task states into workflow_tasks."""
        with session_scope(session_factory) as db:
            for node in self.topological_order():
                existing = db.get(WorkflowTaskModel, node.task_id) or db.scalar(
                    select(WorkflowTaskModel).where(
                        WorkflowTaskModel.idempotency_key == node.idempotency_key
                    )
                )
                if existing is None:
                    db.add(
                        WorkflowTaskModel(
                            id=node.task_id,
                            workflow_id=workflow_id,
                            device_id=node.device_id,
                            name=node.name,
                            status=node.status.value,
                            depends_on_json=json.dumps(node.depends_on),
                            idempotency_key=node.idempotency_key,
                            error_message=node.error_message,
                        )
                    )
                else:
                    if existing.status == WorkflowStatus.COMPLETED.value:
                        continue
                    existing.status = node.status.value
                    existing.error_message = node.error_message

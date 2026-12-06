"""Generic SQLAlchemy repository base isolating DB persistence from domain services."""

from __future__ import annotations

from typing import Generic, TypeVar

from sqlalchemy.orm import Session

from database.models.base import Base

ModelT = TypeVar("ModelT", bound=Base)


class BaseRepository(Generic[ModelT]):
    """Reusable generic repository supporting SQLite and future PostgreSQL backends."""

    def __init__(self, session: Session, model_cls: type[ModelT]) -> None:
        self._session = session
        self._model_cls = model_cls

    def get_by_id(self, entity_id: str) -> ModelT | None:
        """Fetch an entity by primary key or return ``None``."""
        return self._session.get(self._model_cls, entity_id)

    def add(self, entity: ModelT) -> ModelT:
        """Stage and flush a new entity within the active transaction."""
        self._session.add(entity)
        self._session.flush()
        return entity

    def delete(self, entity: ModelT) -> None:
        """Delete an entity within the active transaction."""
        self._session.delete(entity)
        self._session.flush()

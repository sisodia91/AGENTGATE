
from threading import RLock
from typing import Protocol
from uuid import UUID

from provenance.models import ProvenanceLabel


class ProvenanceStore(Protocol):
    """Contract for provenance storage backends."""

    def add_label(
        self,
        label: ProvenanceLabel
    ) -> ProvenanceLabel:
        ...

    def get_labels(
        self,
        session_id: str
    ) -> list[ProvenanceLabel]:
        ...

    def clear_session(
        self,
        session_id: str
    ) -> int:
        ...


class InMemoryProvenanceStore:
    """
    Development-only, in-memory provenance storage.

    Data is process-local and is lost when the application
    restarts. Replace with Redis for shared persistence.
    """

    def __init__(self) -> None:
        self._labels: dict[
            str, dict[UUID, ProvenanceLabel]
        ] = {}

        self._lock = RLock()

    def add_label(
        self,
        label: ProvenanceLabel
    ) -> ProvenanceLabel:
        """Add a label to its associated session."""

        with self._lock:
            session_labels = self._labels.setdefault(
                label.session_id, {}
            )

            if label.label_id in session_labels:
                raise ValueError(
                    "A label with this ID already exists "
                    "in the session."
                )

            stored_label = label.model_copy(deep=True)

            session_labels[label.label_id] = stored_label

            return stored_label.model_copy(deep=True)

    def get_labels(
        self,
        session_id: str
    ) -> list[ProvenanceLabel]:
        """Retrieve all labels belonging to a session."""

        with self._lock:
            session_labels = self._labels.get(
                session_id, {}
            )

            return [
                label.model_copy(deep=True)
                for label in session_labels.values()
            ]

    def clear_session(
        self,
        session_id: str
    ) -> int:
        """Remove all labels belonging to a session."""

        with self._lock:
            removed_labels = self._labels.pop(
                session_id, {}
            )

            return len(removed_labels)

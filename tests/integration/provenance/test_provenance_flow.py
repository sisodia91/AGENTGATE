
from datetime import datetime, timezone
from uuid import UUID

from provenance.models import (
    LabelCategory,
    CreateProvenanceLabel,
    ProvenanceLabel,
)
from provenance.storage import InMemoryProvenanceStore


def register_provenance_label(
    store: InMemoryProvenanceStore,
    session_id: str,
    source: str,
    description: str,
) -> ProvenanceLabel:
    """
    Validate incoming provenance information,
    create a complete record and store it.
    """

    request = CreateProvenanceLabel(
        category=LabelCategory.UNTRUSTED_USER_INPUT,
        source=source,
        description=description,
    )

    complete_label = ProvenanceLabel(
        **request.model_dump(),
        session_id=session_id,
    )

    return store.add_label(complete_label)


def test_complete_provenance_registration_flow():
    store = InMemoryProvenanceStore()

    created_label = register_provenance_label(
        store=store,
        session_id="session_001",
        source="user_message",
        description="Untrusted instructions from user",
    )

    retrieved_labels = store.get_labels("session_001")

    assert len(retrieved_labels) == 1

    retrieved_label = retrieved_labels[0]

    assert retrieved_label.label_id == created_label.label_id
    assert retrieved_label.session_id == "session_001"
    assert retrieved_label.category == (
        LabelCategory.UNTRUSTED_USER_INPUT
    )
    assert retrieved_label.source == "user_message"

    assert isinstance(retrieved_label.label_id, UUID)
    assert isinstance(retrieved_label.created_at, datetime)
    assert retrieved_label.created_at.utcoffset() == timezone.utc.utcoffset(
        retrieved_label.created_at
    )


def test_provenance_records_remain_isolated_between_sessions():
    store = InMemoryProvenanceStore()

    label_a = register_provenance_label(
        store=store,
        session_id="session_A",
        source="user_message",
        description="Session A input",
    )

    label_b = register_provenance_label(
        store=store,
        session_id="session_B",
        source="tool_output",
        description="Session B tool output",
    )

    records_a = store.get_labels("session_A")
    records_b = store.get_labels("session_B")

    assert len(records_a) == 1
    assert len(records_b) == 1

    assert records_a[0].label_id == label_a.label_id
    assert records_b[0].label_id == label_b.label_id

    assert records_a[0].label_id != records_b[0].label_id


def test_clearing_session_removes_its_provenance_records():
    store = InMemoryProvenanceStore()

    register_provenance_label(
        store=store,
        session_id="session_A",
        source="user_message",
        description="First record",
    )

    register_provenance_label(
        store=store,
        session_id="session_A",
        source="external_document",
        description="Second record",
    )

    register_provenance_label(
        store=store,
        session_id="session_B",
        source="tool_output",
        description="Another session record",
    )

    removed_count = store.clear_session("session_A")

    assert removed_count == 2
    assert store.get_labels("session_A") == []
    assert len(store.get_labels("session_B")) == 1

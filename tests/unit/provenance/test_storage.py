
import pytest

from provenance.models import (
    LabelCategory,
    ProvenanceLabel,
)
from provenance.storage import InMemoryProvenanceStore


def create_test_label(
    session_id: str = "session_001",
) -> ProvenanceLabel:
    return ProvenanceLabel(
        category=LabelCategory.UNTRUSTED_USER_INPUT,
        source="user_message",
        description="Test provenance record",
        session_id=session_id,
    )


def test_add_label_stores_provenance_record():
    store = InMemoryProvenanceStore()
    label = create_test_label()

    stored_label = store.add_label(label)

    assert stored_label.label_id == label.label_id
    assert stored_label.session_id == "session_001"


def test_get_labels_retrieves_session_labels():
    store = InMemoryProvenanceStore()
    label = create_test_label()

    store.add_label(label)

    retrieved_labels = store.get_labels("session_001")

    assert len(retrieved_labels) == 1
    assert retrieved_labels[0].label_id == label.label_id


def test_sessions_remain_isolated():
    store = InMemoryProvenanceStore()

    label_a = create_test_label("session_A")
    label_b = create_test_label("session_B")

    store.add_label(label_a)
    store.add_label(label_b)

    assert len(store.get_labels("session_A")) == 1
    assert len(store.get_labels("session_B")) == 1

    assert (
        store.get_labels("session_A")[0].label_id
        == label_a.label_id
    )

    assert (
        store.get_labels("session_B")[0].label_id
        == label_b.label_id
    )


def test_duplicate_label_id_is_rejected():
    store = InMemoryProvenanceStore()

    first_label = create_test_label()

    duplicate_label = first_label.model_copy(deep=True)

    with pytest.raises(ValueError):
        store.add_label(first_label)
        store.add_label(duplicate_label)


def test_modifying_original_label_does_not_change_stored_data():
    store = InMemoryProvenanceStore()
    label = create_test_label()

    store.add_label(label)

    label.description = "Modified outside storage"

    retrieved_labels = store.get_labels("session_001")

    assert retrieved_labels[0].description == (
        "Test provenance record"
    )


def test_modifying_retrieved_label_does_not_change_stored_data():
    store = InMemoryProvenanceStore()
    label = create_test_label()

    store.add_label(label)

    retrieved_labels = store.get_labels("session_001")

    retrieved_labels[0].description = "Modified retrieved copy"

    fresh_labels = store.get_labels("session_001")

    assert fresh_labels[0].description == (
        "Test provenance record"
    )


def test_clear_session_removes_all_session_labels():
    store = InMemoryProvenanceStore()

    store.add_label(create_test_label("session_A"))
    store.add_label(create_test_label("session_A"))
    store.add_label(create_test_label("session_B"))

    removed_count = store.clear_session("session_A")

    assert removed_count == 2
    assert store.get_labels("session_A") == []
    assert len(store.get_labels("session_B")) == 1


def test_clear_nonexistent_session_returns_zero():
    store = InMemoryProvenanceStore()

    removed_count = store.clear_session("unknown_session")

    assert removed_count == 0


from uuid import uuid4

import pytest
import os

pytestmark = pytest.mark.skipif(os.getenv("RUN_REDIS_TESTS") != "1", reason="Set RUN_REDIS_TESTS=1 with local Redis")
from redis import Redis

from provenance.models import LabelCategory, ProvenanceLabel
from provenance.redis_storage import RedisProvenanceStore


@pytest.fixture
def redis_store():
    """
    Create an isolated Redis-backed store for each test.
    """

    client = Redis(
        host="localhost",
        port=6379,
        db=0,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )

    prefix = f"agentgate:test:provenance:{uuid4().hex}"

    try:
        assert client.ping(), "Redis server is unavailable."

        store = RedisProvenanceStore(
            client=client,
            key_prefix=prefix,
        )

        yield store

    finally:
        for key in client.scan_iter(match=f"{prefix}:*"):
            client.delete(key)

        client.close()


def create_test_label(
    session_id: str = "session_001",
) -> ProvenanceLabel:
    """Create a valid provenance label for testing."""

    return ProvenanceLabel(
        category=LabelCategory.UNTRUSTED_USER_INPUT,
        source="user_message",
        description="Test provenance record",
        session_id=session_id,
    )


def test_add_label_stores_provenance_record(redis_store):
    label = create_test_label()

    stored_label = redis_store.add_label(label)

    assert stored_label.label_id == label.label_id

    retrieved_labels = redis_store.get_labels(
        label.session_id
    )

    assert len(retrieved_labels) == 1
    assert retrieved_labels[0].label_id == label.label_id


def test_get_labels_returns_empty_list_for_new_session(
    redis_store,
):
    labels = redis_store.get_labels("empty_session")

    assert labels == []


def test_labels_remain_isolated_between_sessions(
    redis_store,
):
    first_label = create_test_label("session_001")
    second_label = create_test_label("session_002")

    redis_store.add_label(first_label)
    redis_store.add_label(second_label)

    first_results = redis_store.get_labels("session_001")
    second_results = redis_store.get_labels("session_002")

    assert len(first_results) == 1
    assert len(second_results) == 1

    assert first_results[0].label_id == first_label.label_id
    assert second_results[0].label_id == second_label.label_id


def test_duplicate_label_id_is_rejected(redis_store):
    label = create_test_label()

    redis_store.add_label(label)

    duplicate = label.model_copy(
        update={"description": "Duplicate record"}
    )

    with pytest.raises(ValueError, match="already exists"):
        redis_store.add_label(duplicate)


def test_clear_session_removes_all_session_labels(
    redis_store,
):
    first_label = create_test_label()
    second_label = create_test_label()

    redis_store.add_label(first_label)
    redis_store.add_label(second_label)

    removed_count = redis_store.clear_session(
        first_label.session_id
    )

    assert removed_count == 2

    remaining_labels = redis_store.get_labels(
        first_label.session_id
    )

    assert remaining_labels == []


def test_clear_session_does_not_affect_other_sessions(
    redis_store,
):
    first_label = create_test_label("session_001")
    second_label = create_test_label("session_002")

    redis_store.add_label(first_label)
    redis_store.add_label(second_label)

    removed_count = redis_store.clear_session("session_001")

    assert removed_count == 1

    assert redis_store.get_labels("session_001") == []

    remaining_labels = redis_store.get_labels("session_002")

    assert len(remaining_labels) == 1
    assert remaining_labels[0].label_id == second_label.label_id


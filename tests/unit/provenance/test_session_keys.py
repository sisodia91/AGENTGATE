import pytest

from provenance.redis_storage import RedisProvenanceStore


@pytest.mark.parametrize("session_id", ["", "  ", "other:session"])
def test_invalid_session_id(session_id):
    store = RedisProvenanceStore(client=None)
    with pytest.raises(ValueError, match="session ID"):
        store.get_labels(session_id)

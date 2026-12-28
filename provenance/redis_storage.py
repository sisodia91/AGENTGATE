
from redis import Redis

from provenance.models import ProvenanceLabel


class RedisProvenanceStore:
    """
    Redis-backed implementation of provenance storage.

    Stores provenance labels in a Redis hash,
    with one hash per session.
    """

    _CLEAR_SESSION_SCRIPT = """
    local label_count = redis.call("HLEN", KEYS[1])
    redis.call("DEL", KEYS[1])
    return label_count
    """

    def __init__(
        self,
        client: Redis,
        key_prefix: str = "agentgate:provenance",
    ) -> None:
        """Initialize the Redis provenance store."""

        normalized_prefix = key_prefix.strip().rstrip(":")

        if not normalized_prefix:
            raise ValueError("Redis key prefix cannot be empty.")

        self._client = client
        self._key_prefix = normalized_prefix

    def _session_key(self, session_id: str) -> str:
        """Generate the Redis key for a session."""

        if not isinstance(session_id, str) or not session_id.strip() or ":" in session_id:
            raise ValueError("Expected a nonblank session ID without colons.")
        return f"{self._key_prefix}:session:{session_id}"

    def add_label(
        self,
        label: ProvenanceLabel,
    ) -> ProvenanceLabel:
        """Store a provenance label for its session."""

        session_key = self._session_key(label.session_id)

        stored = self._client.hsetnx(
            session_key,
            str(label.label_id),
            label.model_dump_json(),
        )

        if not stored:
            raise ValueError(
                "A label with this ID already exists "
                "in the session."
            )

        return label.model_copy(deep=True)

    def get_labels(
        self,
        session_id: str,
    ) -> list[ProvenanceLabel]:
        """Retrieve all provenance labels for a session."""

        session_key = self._session_key(session_id)

        stored_labels = self._client.hvals(session_key)

        return [
            ProvenanceLabel.model_validate_json(label)
            for label in stored_labels
        ]

    def clear_session(
        self,
        session_id: str,
    ) -> int:
        """Remove all provenance labels belonging to a session."""

        session_key = self._session_key(session_id)

        removed_count = self._client.eval(
            self._CLEAR_SESSION_SCRIPT,
            1,
            session_key,
        )

        return int(removed_count)

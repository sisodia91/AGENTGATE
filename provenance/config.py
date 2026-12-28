import os

from redis import Redis

from .redis_storage import RedisProvenanceStore
from .storage import InMemoryProvenanceStore


def configured_store():
    url = os.environ.get("AGENTGATE_REDIS_URL")
    if not url:
        return InMemoryProvenanceStore()
    client = Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
    return RedisProvenanceStore(client, os.getenv("AGENTGATE_REDIS_PREFIX", "agentgate:provenance"))

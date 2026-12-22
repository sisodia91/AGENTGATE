
# AgentGate – Provenance Module

## 1. Overview

The Provenance module tracks the origin and trust classification of content processed by AgentGate.

It helps identify untrusted inputs and external content so that other security components can make informed decisions when handling potentially unsafe information.

The module supports session-level provenance tracking.

## 2. Supported Label Categories

The module currently supports the following categories:

| Category | Description |
|---|---|
| `prompt_injection` | Content identified as a potential prompt injection |
| `untrusted_user_input` | Content originating from untrusted user input |
| `untrusted_tool_output` | Output received from an untrusted tool |
| `external_content` | Content obtained from an external source |
| `unknown` | Content whose trust classification is unknown |

## 3. Data Model

The provenance data model is implemented in:

`provenance/models.py`

### CreateProvenanceLabel

Represents the input required to register a provenance label.

Fields:

- `category`: Provenance label category.
- `source`: Origin of the content.
- `description`: Description of the provenance record.
- `content_ref`: Optional content reference.
- `content_sha256`: Optional SHA-256 content hash.

### ProvenanceLabel

Extends `CreateProvenanceLabel` with:

- `label_id`: Unique UUID assigned to the label.
- `session_id`: Session associated with the label.
- `created_at`: UTC timestamp of record creation.

Pydantic validation is used to enforce the defined data constraints.

## 4. Storage Architecture

The module defines a common storage contract through the `ProvenanceStore` protocol in:

`provenance/storage.py`

The contract provides three operations:

| Method | Responsibility |
|---|---|
| `add_label()` | Register a provenance label |
| `get_labels()` | Retrieve labels for a session |
| `clear_session()` | Remove all labels belonging to a session |

Two storage implementations are available.

### 4.1 InMemoryProvenanceStore

The in-memory implementation is intended for development and testing.

Characteristics:

- Stores records in Python dictionaries.
- Uses a thread lock for synchronization.
- Keeps records isolated by session.
- Returns independent copies of stored records.
- Does not persist data after application restart.

### 4.2 RedisProvenanceStore

The Redis implementation is located in:

`provenance/redis_storage.py`

It provides Redis-backed session-level provenance storage.

Data organization:

- Each session has a separate Redis hash.
- Each hash field represents a provenance label UUID.
- Each hash value contains the serialized provenance record.

Default key structure:

`agentgate:provenance:session:<session_id>`

Implemented operations:

**Adding a label**

Uses Redis `HSETNX` to prevent duplicate label IDs within a session.

**Retrieving labels**

Uses Redis `HVALS` to retrieve session records and Pydantic to deserialize them.

**Clearing a session**

Uses a Lua script to count and delete the session hash atomically.

The Redis implementation accepts an existing Redis client and an optional key prefix.

## 5. Redis Development Environment

The current local development environment uses Memurai Developer Edition, a Redis-compatible datastore for Windows.

The Python Redis client is provided by the `redis` package.

Install it using:

```powershell
python -m pip install redis
```

Verify the package:

```powershell
python -m pip show redis
```

The local Redis-compatible service is expected to be available at:

- Host: `localhost`
- Port: `6379`
- Database: `0`

Verify connectivity from Python:

```powershell
python -c "import redis; r=redis.Redis(host='localhost', port=6379, decode_responses=True); print(r.ping())"
```

Expected result:

```text
True
```

## 6. Using the Redis Storage Backend

The Redis client is created separately and injected into the storage implementation.

Example:

```python
from redis import Redis

from provenance.redis_storage import RedisProvenanceStore

client = Redis(
    host="localhost",
    port=6379,
    db=0,
    decode_responses=True,
)

store = RedisProvenanceStore(
    client=client,
)

# Register, retrieve and clear provenance records
# through the storage interface.
```

The Redis client and storage backend have separate responsibilities.

Backend selection and application-level configuration are reserved for the integration stage.

## 7. Running Tests

Run model, storage and integration tests:

```powershell
python -m pytest tests/unit/provenance tests/integration/provenance -v
```

Run Redis-specific tests:

```powershell
python -m pytest tests/unit/provenance/test_redis_storage.py -v
```

The current verified test results are:

- Model tests: 7 passed.
- In-memory storage tests: 8 passed.
- Redis storage tests: 6 passed.
- Provenance integration tests: 3 passed.
- Total: 24 passed.

Redis-specific tests require an accessible Redis-compatible service.

## 8. Operational Considerations and Limitations

### Development environment

Memurai Developer Edition is currently used for local development and testing.

Its edition-specific restrictions, including the 10-day restart requirement, must be considered when running demonstrations.

### Session lifecycle

The current Redis implementation does not configure automatic key expiration.

Session cleanup is explicitly available through `clear_session()`.

An appropriate retention and expiration policy must be established before production deployment.

### Retrieval ordering

Redis hash retrieval does not guarantee insertion ordering.

Consumers must not assume that retrieved labels are returned in chronological order.

### Production deployment

Before production use, the deployment must establish:

- Appropriate Redis authentication and access controls.
- Secure network connectivity.
- Persistence and backup policies.
- Session retention and cleanup policies.
- Monitoring and failure handling.
- An appropriate production Redis-compatible service.

The local development configuration must not be treated as production infrastructure.

## 9. Gateway Integration

The provenance module is being developed as part of the existing AgentGate repository.

The module provides the storage interface and its implementations.

Integration with the existing gateway and FastAPI endpoints will follow the team's agreed application structure and API contract.

No separate gateway application is introduced by this module.

## 10. Current Implementation Status

| Component | Status |
|---|---|
| Provenance data models | Implemented |
| In-memory storage | Implemented |
| Redis storage | Implemented |
| Model unit tests | Passed |
| In-memory storage tests | Passed |
| Redis storage tests | Passed |
| Provenance integration tests | Passed |
| Backend configuration | Pending |
| Gateway/API integration | Pending |
| Production deployment configuration | Pending |

---

**Module:** AgentGate Provenance

**Purpose:** Session-level provenance tracking and storage.

**Implementation:** Python, Pydantic, Redis client and Redis-compatible storage.

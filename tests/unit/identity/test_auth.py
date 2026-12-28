from datetime import datetime, timedelta, timezone

import pytest

from identity.auth import (
    DevelopmentTokenStore,
    AuthenticationError
)


@pytest.fixture
def store():
    return DevelopmentTokenStore()


def test_valid_token(store):

    token = store.issue_token("agent_001", "demo-user")

    identity = store.authenticate(token, "agent_001")

    assert identity.agent_id == "agent_001"
    assert identity.subject == "demo-user"


@pytest.mark.parametrize("token", [None, ""])
def test_missing_token(store, token):

    with pytest.raises(AuthenticationError, match="Missing token"):
        store.authenticate(token, "agent_001")


def test_invalid_token(store):

    with pytest.raises(AuthenticationError, match="Invalid token"):
        store.authenticate("fake-token", "agent_001")


def test_expired_token():

    now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]

    store = DevelopmentTokenStore(clock=lambda: now[0])

    token = store.issue_token(
        "agent_001",
        "demo-user",
        ttl_seconds=10
    )

    now[0] += timedelta(seconds=10)

    with pytest.raises(AuthenticationError, match="Expired token"):
        store.authenticate(token, "agent_001")


def test_agent_identity_mismatch(store):

    token = store.issue_token("agent_001", "demo-user")

    with pytest.raises(
        AuthenticationError,
        match="Agent identity mismatch"
    ):
        store.authenticate(token, "agent_002")


@pytest.mark.parametrize("ttl", [0, -1])
def test_invalid_token_lifetime(store, ttl):

    with pytest.raises(ValueError):
        store.issue_token("agent_001", "demo-user", ttl)

@pytest.mark.parametrize("token", [42, [], ["sample"], False])
def test_non_string_token(store, token):
    with pytest.raises(AuthenticationError, match="Invalid token"):
        store.authenticate(token, "agent_001")

"""Shared pytest fixtures for all AgentGate modules."""
import pytest

from audit.schema import AuditEvent


@pytest.fixture
def log_path(tmp_path):
    """A fresh, empty audit log file path for each test (auto-deleted)."""
    return str(tmp_path / "audit.jsonl")


@pytest.fixture
def make_event():
    """Factory that builds a mock AuditEvent. Override fields as needed."""
    def _make(decision="allow", **kwargs):
        defaults = dict(
            agent="mock-agent-1",
            tool="mock_tool",
            decision=decision,
            session_id="mock-session-1",
            reason="mock data",
        )
        defaults.update(kwargs)
        return AuditEvent(**defaults)
    return _make


@pytest.fixture(scope="session")
def api(tmp_path_factory):

    from fastapi.testclient import TestClient

    with pytest.MonkeyPatch.context() as env:

        env.setenv(
            "DATABASE_URL",
            "sqlite:///"
            + (tmp_path_factory.mktemp("db") / "test.db").as_posix()
        )

        from approvals.backend.main import app, engine

        with TestClient(app) as client:
            yield client

        engine.dispose()



"""Tests for recording and retrieving audit events."""
import pytest

from audit.log import append, read_all
from audit.schema import AuditEvent


def test_record_and_retrieve_one_event(log_path, make_event):
    append(log_path, make_event())
    records = read_all(log_path)
    assert len(records) == 1
    assert records[0]["agent"] == "mock-agent-1"
    assert records[0]["decision"] == "allow"


def test_events_keep_their_order(log_path, make_event):
    for d in ("allow", "deny", "require_approval"):
        append(log_path, make_event(d))
    decisions = [r["decision"] for r in read_all(log_path)]
    assert decisions == ["allow", "deny", "require_approval"]


def test_record_has_all_required_fields(log_path, make_event):
    rec = append(log_path, make_event())
    for field in ("timestamp", "agent", "tool", "decision",
                  "prev_hash", "hash", "request_id", "session_id"):
        assert rec[field] != ""


def test_read_all_on_missing_file_returns_empty(log_path):
    assert read_all(log_path) == []


def test_append_never_removes_old_records(log_path, make_event):
    append(log_path, make_event(tool="first"))
    before = read_all(log_path)
    append(log_path, make_event(tool="second"))
    after = read_all(log_path)
    assert after[:1] == before  # old record is unchanged


def test_invalid_decision_is_rejected():
    with pytest.raises(ValueError):
        AuditEvent(agent="a", tool="t", decision="maybe", session_id="s")


def _append_mock_event(path, number):
    from audit.log import append
    from audit.schema import AuditEvent

    append(path, AuditEvent(agent="mock", tool="test", decision="deny", session_id=str(number)))


def test_simultaneous_processes_keep_one_chain(log_path):
    from concurrent.futures import ProcessPoolExecutor
    from itertools import repeat
    from audit import log

    with ProcessPoolExecutor(max_workers=4) as pool:
        list(pool.map(_append_mock_event, repeat(log_path), range(20)))
    assert log.verify(log_path) == (True, None)
    assert {row["session_id"] for row in log.read_all(log_path)} == {str(i) for i in range(20)}

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from audit import log
from integration.demo import sample_request, simulate
from integration.flow import evaluate, sample_guard
from provenance.storage import InMemoryProvenanceStore


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    with pytest.MonkeyPatch.context() as env:
        env.setenv("DATABASE_URL", "sqlite:///" + (tmp_path_factory.mktemp("db") / "test.db").as_posix())
        from approvals.backend.main import app, engine
        with TestClient(app) as client:
            yield client
        engine.dispose()


@pytest.fixture
def case(api, log_path):
    guard, store = sample_guard(), InMemoryProvenanceStore()
    return dict(guard=guard, store=store, api=api, audit_path=log_path,
                wait_for_review=simulate, **sample_request(guard, store))


@pytest.mark.parametrize("mode", ["approved", "denied", "timeout", "pending", "disabled", "new_label"])
def test_review(case, mode):
    def review(api, approval):
        url = f"/approvals/{approval}"
        detail = api.get(url).json()
        assert detail["request"]["status"] == "pending"
        data = detail["evidence"][0]["supporting_data"]
        assert data["session_id"] == case["session"]
        assert data["categories"] == ["external_content"]
        assert data["request_id"] == log.read_all(case["audit_path"])[0]["request_id"]
        if mode == "pending":
            return
        if mode == "timeout":
            from approvals.backend.database import SessionLocal
            from approvals.backend.models import ApprovalRequest
            with SessionLocal() as db:
                db.get(ApprovalRequest, approval).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
                db.commit()
            assert api.get(url).json()["result"]["reviewer"] == "SYSTEM"
            return
        if mode == "disabled":
            case["guard"].tool_registry.deactivate_tool("send_email")
        if mode == "new_label":
            from provenance.models import ProvenanceLabel
            case["store"].add_label(ProvenanceLabel(session_id=case["session"], source="doc",
                                                    description="new", category="prompt_injection"))
        payload = dict(decision="denied" if mode == "denied" else "approved", reviewer="Test")
        assert api.post(url + "/decision", json=payload).status_code == 200
        assert api.post(url + "/decision", json=payload).status_code == 400

    case["wait_for_review"] = review
    result = evaluate(**case)
    records = log.read_all(case["audit_path"])
    expected = "allow" if mode == "approved" else "deny"
    assert [r["decision"] for r in records] == ["require_approval", expected]
    assert records[0]["request_id"] == result["request_id"]
    assert log.verify(case["audit_path"]) == (True, None)


@pytest.mark.parametrize("change", ["agent", "manifest", "endpoint", "prompt"])
def test_early_denial(case, change):
    if change == "manifest":
        case["manifest"]["description"] = "changed"
    elif change == "prompt":
        from provenance.models import ProvenanceLabel
        case["store"].add_label(ProvenanceLabel(session_id=case["session"], source="doc",
                                                description="blocked", category="prompt_injection"))
    else:
        case[change] = "unknown"
    case["api"] = None
    assert evaluate(**case)["decision"] == "deny"
    assert len(log.read_all(case["audit_path"])) == 1


def test_outage(case):
    def offline(request):
        raise httpx.ConnectError("offline")
    with httpx.Client(transport=httpx.MockTransport(offline), base_url="http://test") as client:
        case["api"] = client
        assert evaluate(**case)["decision"] == "deny"


def test_clean_read_other_session(case):
    case.update(session="clean", agent="agent_002", tool="read_file",
                endpoint="https://files.example/mcp",
                manifest=case["guard"].manifest_guard.load_manifest("read_file.json"))
    assert evaluate(**case)["decision"] == "allow"


def test_corrupted_audit_stops_flow(case):
    from pathlib import Path
    Path(case["audit_path"]).write_text("broken\n")
    with pytest.raises(log.CorruptedLogError):
        evaluate(**case)

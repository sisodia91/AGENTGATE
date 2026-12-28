from datetime import datetime

import pytest


@pytest.fixture
def approval(api):
    response = api.post("/approvals", json={
        "title": "Mock review", "description": "Test only",
        "requested_by": "agent_001", "action_type": "read_file",
        "timeout_minutes": 5,
        "evidence": {"summary": "Mock", "source": "test", "risk_reason": "Review"},
    })
    assert response.status_code == 201
    return response.json()


def test_deadline_and_evidence(api, approval):
    start = datetime.fromisoformat(approval["created_at"])
    end = datetime.fromisoformat(approval["expires_at"])
    assert (end - start).total_seconds() == 300
    detail = api.get("/approvals/" + approval["id"]).json()
    assert detail["request"]["status"] == "pending"
    assert detail["evidence"][0]["affected_resources"] == []


@pytest.mark.parametrize("decision", ["approved", "denied"])
def test_decision_visible_in_list_and_detail(api, approval, decision):
    path = "/approvals/" + approval["id"]
    payload = {"reviewer": " Reviewer A ", "decision": decision, "comments": "Checked"}
    response = api.post(path + "/decision", json=payload)
    assert response.status_code == 200
    detail = api.get(path).json()
    assert detail["result"]["reviewer"] == "Reviewer A"
    listed = next(row for row in api.get("/approvals").json() if row["id"] == approval["id"])
    assert listed["status"] == decision
    assert listed["result"] == detail["result"]
    assert listed["result"]["comments"] == "Checked"
    assert api.post(path + "/decision", json=payload).status_code == 400


@pytest.mark.parametrize("name", ["", "   "])
def test_blank_reviewer(api, approval, name):
    url = f"/approvals/{approval['id']}/decision"
    assert api.post(url, json={"reviewer": name, "decision": "approved"}).status_code == 422


def test_unknown_request(api):
    result = api.post("/approvals/missing/decision", json={"reviewer": "A", "decision": "denied"})
    assert result.status_code == 404

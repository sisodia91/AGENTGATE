from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from audit import log
from integration.demo import sample_request, simulate
from integration.flow import evaluate, sample_guard
from provenance.models import ProvenanceLabel
from provenance.storage import InMemoryProvenanceStore
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch


@pytest.fixture
def fake_clock():

    return [
        datetime(2026, 1, 1, tzinfo=timezone.utc)
    ]


@pytest.fixture
def case(api, log_path, fake_clock):

    guard = sample_guard()
    store = InMemoryProvenanceStore()

    identity_store = DevelopmentTokenStore(
        clock=lambda: fake_clock[0]
    )

    kill_switch = KillSwitch()

    data = sample_request(guard, store)

    token = identity_store.issue_token(
        data["agent"],
        "test-user"
    )

    return dict(
        guard=guard,
        store=store,
        api=api,
        audit_path=log_path,
        wait_for_review=simulate,
        identity_store=identity_store,
        kill_switch=kill_switch,
        token=token,
        **data
    )


# =====================================================
# HUMAN APPROVAL INTEGRATION TESTS
# =====================================================

@pytest.mark.parametrize(
    "mode",
    [
        "approved",
        "denied",
        "timeout",
        "pending",
        "disabled",
        "new_label"
    ]
)
def test_review(case, mode):

    def review(api, approval):

        url = f"/approvals/{approval}"

        detail = api.get(url).json()

        assert detail["request"]["status"] == "pending"

        data = detail["evidence"][0]["supporting_data"]

        assert data["session_id"] == case["session"]
        assert data["categories"] == ["external_content"]

        assert data["request_id"] == log.read_all(
            case["audit_path"]
        )[0]["request_id"]

        if mode == "pending":
            return

        if mode == "timeout":

            from approvals.backend.database import SessionLocal
            from approvals.backend.models import ApprovalRequest

            with SessionLocal() as db:

                db.get(
                    ApprovalRequest,
                    approval
                ).expires_at = (
                    datetime.now(timezone.utc)
                    - timedelta(minutes=1)
                )

                db.commit()

            assert api.get(url).json()["result"]["reviewer"] == "SYSTEM"

            return

        if mode == "disabled":

            case["guard"].tool_registry.deactivate_tool(
                "send_email"
            )

        if mode == "new_label":

            case["store"].add_label(
                ProvenanceLabel(
                    session_id=case["session"],
                    source="doc",
                    description="new",
                    category="prompt_injection"
                )
            )

        payload = dict(
            decision="denied" if mode == "denied" else "approved",
            reviewer="Test"
        )

        assert api.post(
            url + "/decision",
            json=payload
        ).status_code == 200

        assert api.post(
            url + "/decision",
            json=payload
        ).status_code == 400

    case["wait_for_review"] = review

    result = evaluate(**case)

    records = log.read_all(case["audit_path"])

    expected = "allow" if mode == "approved" else "deny"

    assert [
        r["decision"]
        for r in records
    ] == ["require_approval", expected]

    assert records[0]["request_id"] == result["request_id"]

    assert log.verify(case["audit_path"]) == (True, None)


# =====================================================
# REGISTRY AND PROVENANCE REJECTION TESTS
# =====================================================

@pytest.mark.parametrize(
    "change",
    ["agent", "manifest", "endpoint", "prompt"]
)
def test_early_denial(case, change):

    if change == "manifest":

        case["manifest"]["description"] = "changed"

    elif change == "prompt":

        case["store"].add_label(
            ProvenanceLabel(
                session_id=case["session"],
                source="doc",
                description="blocked",
                category="prompt_injection"
            )
        )

    else:

        case[change] = "unknown"

        if change == "agent":

            case["token"] = case["identity_store"].issue_token(
                "unknown",
                "test-user"
            )

    case["api"] = None

    result = evaluate(**case)

    assert result["decision"] == "deny"

    assert len(log.read_all(case["audit_path"])) == 1

    assert log.verify(case["audit_path"]) == (True, None)


# =====================================================
# APPROVAL SERVICE OUTAGE TEST
# =====================================================

def test_outage(case):

    def offline(request):

        raise httpx.ConnectError("offline")

    with httpx.Client(
        transport=httpx.MockTransport(offline),
        base_url="http://test"
    ) as client:

        case["api"] = client

        assert evaluate(**case)["decision"] == "deny"


# =====================================================
# SESSION ISOLATION AND FILE-READ TEST
# =====================================================

def test_clean_read_other_session(case):

    case.update(
        session="clean",
        agent="agent_002",
        tool="read_file",
        endpoint="https://files.example/mcp",
        manifest=case["guard"].manifest_guard.load_manifest(
            "read_file.json"
        )
    )

    case["token"] = case["identity_store"].issue_token(
        "agent_002",
        "test-user"
    )

    assert evaluate(**case)["decision"] == "allow"


# =====================================================
# AUDIT INTEGRITY TEST
# =====================================================

def test_corrupted_audit_stops_flow(case):

    Path(case["audit_path"]).write_text(
        "broken\n",
        encoding="utf-8"
    )

    with pytest.raises(log.CorruptedLogError):

        evaluate(**case)


# =====================================================
# IDENTITY AND KILL SWITCH INTEGRATION TESTS
# =====================================================

@pytest.mark.parametrize(
    "scenario, expected_reason",
    [
        ("missing", "Missing token"),
        ("invalid", "Invalid token"),
        ("expired", "Expired token"),
        ("mismatch", "Agent identity mismatch"),
        ("individual_stop", "Kill switch active"),
        ("global_stop", "Kill switch active"),
    ]
)
def test_identity_denial(
    case,
    fake_clock,
    scenario,
    expected_reason
):

    if scenario == "missing":

        case["token"] = None

    elif scenario == "invalid":

        case["token"] = "fake-token"

    elif scenario == "expired":

        fake_clock[0] += timedelta(seconds=300)

    elif scenario == "mismatch":

        case["token"] = case["identity_store"].issue_token(
            "agent_002",
            "test-user"
        )

    elif scenario == "individual_stop":

        case["kill_switch"].stop_agent(
            case["agent"],
            "Suspicious activity"
        )

    elif scenario == "global_stop":

        case["kill_switch"].stop_all(
            "Security emergency"
        )

    # The request must be denied before reaching the Approval API.

    case["api"] = None

    result = evaluate(**case)

    assert result["decision"] == "deny"

    assert expected_reason in result["reason"]

    records = log.read_all(case["audit_path"])

    assert len(records) == 1

    assert log.verify(case["audit_path"]) == (True, None)


# =====================================================
# IDENTITY RECHECK AFTER HUMAN APPROVAL
# =====================================================

@pytest.mark.parametrize(
    "scenario",
    [
        "individual_stop",
        "global_stop",
        "expired"
    ]
)
def test_identity_changes_during_review(
    case,
    fake_clock,
    scenario
):

    def review(api, approval):

        simulate(api, approval)

        if scenario == "individual_stop":

            case["kill_switch"].stop_agent(
                case["agent"],
                "Agent blocked during review"
            )

        elif scenario == "global_stop":

            case["kill_switch"].stop_all(
                "Emergency stop during review"
            )

        elif scenario == "expired":

            fake_clock[0] += timedelta(seconds=300)

    case["wait_for_review"] = review

    result = evaluate(**case)

    assert result["decision"] == "deny"

    expected_reason = (
        "Expired token"
        if scenario == "expired"
        else "Kill switch active"
    )

    assert expected_reason in result["reason"]

    records = log.read_all(case["audit_path"])

    assert [
        record["decision"]
        for record in records
    ] == ["require_approval", "deny"]

    assert records[0]["request_id"] == records[1]["request_id"]

    assert log.verify(case["audit_path"]) == (True, None)

@pytest.mark.parametrize("fail_after_review", [False, True])
def test_provenance_outage_denies(case, monkeypatch, fail_after_review):
    from redis.exceptions import ConnectionError

    def unavailable(session):
        raise ConnectionError("test storage outage")

    def review(api, approval):
        simulate(api, approval)
        monkeypatch.setattr(case["store"], "get_labels", unavailable)

    if fail_after_review:
        case["wait_for_review"] = review
    else:
        monkeypatch.setattr(case["store"], "get_labels", unavailable)
    result = evaluate(**case)
    assert result["decision"] == "deny"
    assert "Provenance" in result["reason"]

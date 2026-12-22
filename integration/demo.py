import argparse
import os
import time
from uuid import uuid4

import httpx
from audit import log
from integration.flow import evaluate, sample_guard
from provenance.models import ProvenanceLabel
from provenance.storage import InMemoryProvenanceStore
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch


def sample_request(guard, store):
    session = str(uuid4())
    store.add_label(ProvenanceLabel(session_id=session, category="external_content",
                                    source="sample email", description="External message"))
    return dict(session=session, agent="agent_001", tool="send_email",
                endpoint="https://email.example/mcp",
                manifest=guard.manifest_guard.load_manifest("send_email.json"))


def manual(api, approval):
    print("Review this ID in the local dashboard or Swagger:", approval, flush=True)
    for _ in range(130):
        detail = api.get(f"/approvals/{approval}").raise_for_status().json()
        if detail["request"]["status"] != "pending":
            return
        time.sleep(1)
    raise TimeoutError


def simulate(api, approval):
    api.post(f"/approvals/{approval}/decision",
             json={"decision": "approved", "reviewer": "Simulated reviewer"}).raise_for_status()

def run(api, callback):

    guard = sample_guard()
    store = InMemoryProvenanceStore()

    identity_store = DevelopmentTokenStore()
    kill_switch = KillSwitch()

    path = "demo-audit.jsonl"

    data = sample_request(guard, store)

    token = identity_store.issue_token(
        agent_id=data["agent"],
        subject="integration-demo"
    )

    print("Agent:", data["agent"])
    print("Development identity token issued")
    print("Session:", data["session"])
    print("Provenance label: external_content")

    result = evaluate(
        guard,
        store,
        path,
        api,
        wait_for_review=callback,
        identity_store=identity_store,
        kill_switch=kill_switch,
        token=token,
        **data
    )

    for event in log.read_all(path):

        if event["request_id"] == result["request_id"]:
            print(
                event["decision"],
                "-",
                event["reason"]
            )

    print(
        "Audit chain valid:",
        log.verify(path)[0],
        "|",
        path
    )

    print("Demo only. No email was sent.")

    if callback is simulate and result["decision"] != "allow":
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Wait for a local human review")
    if parser.parse_args().live:
        with httpx.Client(base_url="http://127.0.0.1:8001", trust_env=False) as api:
            run(api, manual)
    else:
        os.environ["DATABASE_URL"] = "sqlite:///./demo-approvals.db"
        from fastapi.testclient import TestClient
        from approvals.backend.main import app
        print("Offline demo with simulated reviewer")
        with TestClient(app) as api:
            run(api, simulate)

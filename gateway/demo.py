"""Run the HTTP Gateway, approvals and MCP fixtures locally with simulated review."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from audit import log
from gateway.app import GatewayDependencies, create_app
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from integration.demo import simulate
from integration.flow import sample_guard
from policy.engine import LocalPolicyEvaluator
from provenance.storage import InMemoryProvenanceStore


def main():
    with TemporaryDirectory() as folder:
        os.environ["DATABASE_URL"] = "sqlite:///" + (Path(folder) / "approvals.db").as_posix()
        from approvals.backend.main import app, engine

        audit_path = str(Path(folder) / "events.jsonl")
        identity = DevelopmentTokenStore()
        agent, session = "agent_001", "demo-session"
        headers = {"Authorization": "Bearer " + identity.issue_token(agent, "demo")}
        try:
            with TestClient(app) as approvals:
                deps = GatewayDependencies(sample_guard(), identity, KillSwitch(),
                                           InMemoryProvenanceStore(), approvals, LocalPolicyEvaluator(),
                                           simulate, audit_path, {session: agent})
                with TestClient(create_app(deps)) as gateway:
                    cases = [
                        ("read_file", {"file_path": "demo/readme.txt"}, ["allow"]),
                        ("read_file", {"file_path": "outside-demo"}, ["deny"]),
                        ("send_email", {"recipient": "demo@example.invalid", "subject": "Demo",
                                        "body": "Mock message"}, ["require_approval", "allow"]),
                    ]
                    for tool, arguments, expected in cases:
                        result = gateway.post("/v1/tool-calls", headers=headers, json={
                            "agent_id": agent, "session_id": session,
                            "tool_name": tool, "arguments": arguments,
                        }).raise_for_status().json()
                        events = [row["decision"] for row in log.read_all(audit_path)
                                  if row["request_id"] == result["request_id"]]
                        if events != expected or result["simulated"] != (expected[-1] == "allow"):
                            raise RuntimeError(f"Unexpected flow for {tool}: {result}")
                        print(tool, "->", " -> ".join(events), "|", result["output"] or "No tool call")
                if not log.verify(audit_path)[0]:
                    raise RuntimeError("Audit verification failed")
                print("Audit chain valid. Human review simulated. No external tools contacted.")
        finally:
            engine.dispose()


if __name__ == "__main__":
    main()

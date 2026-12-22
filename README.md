# AgentGate | Four-module integration demo

Work in an extracted copy first. Use Python 3.12 and Windows Command Prompt in the folder containing this README. The root requirements cover this demo. The registry SBOM describes the original registry environment only.

## 1. Try it without a server

    python -m venv .venv
    .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt
    python -m pytest -q
    python -m integration.demo

Expect 103 passed and 6 skipped without Redis. The demo runs the real local approval API through FastAPI TestClient and uses a simulated reviewer. Look for require_approval, allow and Audit chain valid: True. No tool is executed. Open demo-audit.jsonl to compare the request IDs. The offline SQLite file is demo-approvals.db.

## 2. Review a request yourself

Use three CMD terminals in this folder. Stop any earlier approval server using port 8001 first.

Terminal A starts Ruchika's API with a separate local database.

    set "DATABASE_URL=sqlite:///./approvals_local_test.db"
    .venv\Scripts\python -m uvicorn approvals.backend.main:app --host 127.0.0.1 --port 8001

Terminal B starts the dashboard. Use a current Node.js LTS installation with npm.

    cd approvals\frontend
    npm ci
    npm run dev -- --host 127.0.0.1 --port 5173 --strictPort

Terminal C submits a sample request.

    .venv\Scripts\python -m integration.demo --live

Visit http://127.0.0.1:5173 and refresh after submission. Select the request matching the ID in terminal C. Click Approve or Deny within two minutes. Watch terminal C for the final decision. Repeat with a new request and leave it pending to see timeout denial. Only requests created by this running demo feed back to its audit log. To stop the servers use Ctrl+C.

## 3. Understand the flow

1. integration/demo.py creates sample data. Vanshika's store keeps an external_content label for a single session. It does not automatically detect malicious input.
2. integration/flow.py asks Aryan's registry/registry_guard.py to check the agent, tool, endpoint, manifest and trusted hash. Failure goes directly to Tripti's audit log.
3. The temporary rules deny a prompt_injection label, allow a clean read_file example and require review for send_email or a labelled file read. Replace these rules when the policy and gateway are ready.
4. Ruchika's approvals/backend receives the request and label references. The demo checks the returned approval ID, evidence, decision and current registry and label state.
5. Tripti's audit/log.py links decisions in a JSONL file. A broken chain stops the demo. A local chain alone cannot detect every edit, including deletion of the final record.

## 4. Verification and limits

The 13 new cases are in tests/integration/test_four_modules.py. To include the six original Redis tests, use a disposable local Redis instance on localhost port 6379, database 0. Then run in an activated terminal:

    set "RUN_REDIS_TESTS=1"
    python -m pytest -q

The demo uses in-memory labels even when the Redis tests are enabled. The combined test run covered 109 cases on Linux with Python 3.12. Frontend build command in approvals/frontend is npm run build.

Use only sample data on localhost. Reviewer identity is self-reported. This is a single-process demo with a single audit writer, no persistent orchestration, no real policy engine, identity service, gateway or tool execution. Approval covers a sample action only. Before deployment bind approvals to authenticated identities and exact action arguments, handle concurrent decisions and durable audit delivery, and test the actual gateway. PostgreSQL was not exercised.

## 5. Source snapshots and Git

Aryan 8213423, Vanshika 1ce42df, Tripti eb46e7c, Ruchika b945a08. Original module tests are included. Redis tests are opt-in. Approval imports now use the approvals.backend package. Run the server from the root. The dashboard defaults to localhost and can be configured with VITE_API_URL.

This snapshot contains no Git history. Keep your existing AGENTGATE clone. After checking the demo, create a separate integration branch from origin/develop in that clone. Merge the two verified feature commits there to preserve history. Review differences against this extracted folder before bringing over the integration files, audit, approvals, tests, root requirements, pytest.ini, README and ignore rules. Preserve any newer team changes. Re-run tests on that branch and review a pull request into develop before considering main.

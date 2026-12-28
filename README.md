# AgentGate

Run a local agent tool request through identity, kill switch, registry and manifest checks, provenance, policy, human review, audit logging and an in-memory MCP tool server. The two tools return fixture data. The email tool never sends a message.

## Run the demo on Windows

Extract the ZIP and open Command Prompt in the folder containing this README. Use Python 3.12.

```bat
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m gateway.demo
```

On macOS or Linux use `python3.12 -m venv .venv`, then use `.venv/bin/python` for the remaining commands. The demo creates a temporary SQLite database and audit log. Expected output includes:

```text
read_file -> allow | AgentGate sample file.
read_file -> deny | No tool call
send_email -> require_approval -> allow | Simulated email accepted. No message was sent.
Audit chain valid. Human review simulated. No external tools contacted.
```

## Live human review

Start each command in its own terminal from the project root, with the virtual environment active. Activate on Windows with `.venv\Scripts\activate.bat`.

1. Start the approval backend with `python -m uvicorn approvals.backend.main:app --host 127.0.0.1 --port 8001`.
2. In `approvals/frontend` run `npm ci --include=dev` and `npm run dev -- --host 127.0.0.1 --port 5173 --strictPort`. Open http://127.0.0.1:5173.
3. Start `python -m gateway.server`. Keep the terminal open. It prints a local demo token valid for 15 minutes and a session ID for agent_001.
4. At http://127.0.0.1:8000/docs choose **Authorize** and paste just the token. Open **POST /v1/tool-calls**, choose **Try it out**, replace SESSION below with the printed ID, and execute.

```json
{"agent_id":"agent_001","session_id":"SESSION","tool_name":"send_email","arguments":{"recipient":"demo@example.invalid","subject":"Demo","body":"Mock message"}}
```

5. Refresh the dashboard, select the request matching the ID printed by the Gateway, enter a local reviewer name, and approve or deny within two minutes. The waiting Gateway call returns the decision and any simulated output. The Gateway writes `gateway-audit.jsonl`. Expiry, denial and unavailable approval service all prevent tool execution.

Use synthetic data locally. Reviewer names are self-reported. Demo tokens and stop states are process-local. Real identity providers, credential injection and deployment are future work. The earlier `python -m integration.demo` and its `--live` option still exercise the decision flow directly.

## Verification

Run `python -m pytest -q`. To include six Redis tests, start a disposable Redis server on localhost:6379 and set `RUN_REDIS_TESTS=1` before running pytest. In Windows Command Prompt use `set RUN_REDIS_TESTS=1`. Build the dashboard with `npm run build` in its folder.

[Integration checklist](docs/integration-checklist.md) · [Contracts](docs/integration-contracts.md) · [Architecture](docs/project-structure.md) · [Owners](docs/team-responsibilities.md) · [Policy decisions](policy/docs/scoring_proposal.md)

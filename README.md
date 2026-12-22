# AgentGate — AI Agent Security Gateway

## Project Overview

AgentGate is an AI agent security gateway designed to secure
AI agent tool requests through identity verification, registry
validation, provenance tracking, policy evaluation, human
approval and tamper-evident audit logging.

The project is currently in Phase One development.

Five modules have been implemented and integrated in a
development demonstration. Gateway and Policy Engine
integration are the remaining major tasks.

## Team and Module Responsibilities

| Member | Assigned Module | Status |
|---|---|---|
| Aryan | Registry, Manifest Guard and Integration | Implemented and integrated |
| Archit | Gateway and MCP Communication | In progress |
| Sagar | Identity, Credential Security and Kill Switch | Development implementation completed by Aryan |
| Satya | Policy Engine and Risk Assessment | Being handled by Archit |
| Vanshika | Provenance Tracking and Integration | Implemented and integrated |
| Ruchika | Human Approval Service and Dashboard | Implemented and integrated |
| Tripti | Audit Logging and Testing | Implemented and integrated |

The remaining Gateway and Policy Engine integration work
is being coordinated with Archit.

## Technology Stack

- Python 3.12
- FastAPI
- Pydantic
- JSON Schema
- SHA-256 hashing
- Redis
- SQLAlchemy
- SQLite
- React
- TypeScript
- Vite
- pytest
- Git and GitHub

Planned integrations include:

- Open Policy Agent (OPA) and Rego
- Keycloak and OIDC
- Vault or OpenBao
- MCP and HTTP tool adapters

## Project Structure

```text
AGENTGATE/
├── approvals/
│   ├── backend/
│   └── frontend/
├── audit/
├── docs/
├── gateway/
├── identity/
│   ├── models.py
│   ├── auth.py
│   ├── kill_switch.py
│   ├── credential_security.md
│   ├── demo.py
│   └── README.md
├── integration/
│   ├── flow.py
│   └── demo.py
├── policy/
├── provenance/
├── registry/
├── tests/
├── requirements.txt
├── pytest.ini
└── README.md
```

## 1. Installation

Clone the repository if you do not already have a local copy.

```cmd
git clone https://github.com/sisodia91/AGENTGATE.git
cd AGENTGATE
```

Access to the private repository is required.

Create and activate a Python virtual environment using
Windows Command Prompt.

```cmd
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

## 2. Automated Testing

Run the complete test suite.

```cmd
python -m pytest -q
```

Expected result without Redis:

```text
126 passed, 6 skipped
```

### Test Coverage

| Module | Test Cases |
|---|---:|
| Registry and Manifest Guard | 50 |
| Provenance Tracking | 24 |
| Audit Logging | 22 |
| Identity and Kill Switch | 14 |
| Combined Integration Tests | 22 |
| Total | 132 |

Six Redis-dependent tests are disabled by default.

To run the complete suite, start a disposable local Redis
instance on localhost port 6379 and execute:

```cmd
set "RUN_REDIS_TESTS=1"
python -m pytest -q
```

## 3. Identity Module

The identity module provides a development authentication
and kill-switch proof of concept.

It verifies:

- Missing tokens
- Invalid tokens
- Expired tokens
- Agent identity mismatches
- Individual agent blocking
- Global agent blocking

The development token issuer creates temporary tokens.
Token hashes and identity information are stored in memory.

The kill switch can block an individual agent or all agents.
Removing a global stop preserves individual agent blocks.

Run the independent identity demonstration:

```cmd
python -m identity.demo
```

Run the identity unit tests:

```cmd
python -m pytest tests/unit/identity -v
```

Expected result: 14 passed.

## 4. Credential Security

The proposed credential security design is documented in:

```text
identity/credential_security.md
```

Agents must never receive tool credentials directly.

In the proposed production architecture, the trusted
gateway adapter retrieves credentials only after a valid
final allow decision.

Real credential retrieval and injection have not yet
been implemented.

## 5. Run the Offline Integration Demo

```cmd
python -m integration.demo
```

Expected output:

```text
Offline demo with simulated reviewer
Agent: agent_001
Development identity token issued
Session: ...
Provenance label: external_content
require_approval - Review required for send_email
allow - Review approved
Audit chain valid: True
Demo only. No email was sent.
```

The offline demo uses FastAPI TestClient and a simulated
human reviewer.

## 6. Run the Live Approval Dashboard

Open three separate Command Prompt terminals.

### Terminal 1 — Backend

Run from the project root.

```cmd
.venv\Scripts\activate.bat
set "DATABASE_URL=sqlite:///./approvals_local_test.db"
python -m uvicorn approvals.backend.main:app --host 127.0.0.1 --port 8001
```

API documentation:

http://127.0.0.1:8001/docs

### Terminal 2 — Frontend

Node.js and npm are required.

```cmd
cd approvals\frontend
npm ci --include=dev
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Approval Dashboard:

http://127.0.0.1:5173

### Terminal 3 — Live Integration

Run from the project root.

```cmd
.venv\Scripts\activate.bat
python -m integration.demo --live
```

Refresh the dashboard and select the generated approval
request using its displayed approval ID.

Click Approve or Deny within two minutes.

An expired approval request is automatically denied.

The final security decision is displayed in Terminal 3
and recorded in the audit log.

## 7. Current Integration Workflow

```text
AI Agent Request
        |
        v
Identity and Authentication
        |
        v
Kill Switch Verification
        |
        v
Registry and Manifest Guard
        |
        v
Provenance Tracking
        |
        v
Temporary Policy Logic
        |
        v
Human Approval (if required)
        |
        v
Security Reverification
        |
        v
Final Decision
        |
        v
Audit Logging
```

Requests rejected at an earlier security stage are also
recorded in the audit log.

Authentication, kill-switch state, registry information
and provenance are checked again after successful human
approval.

This prevents an approved demonstration request from
receiving a final allow decision if its relevant security
context changes during the review.

The integration file is:

```text
integration/flow.py
```

## 8. Available Demonstration Tools

| Tool | Purpose |
|---|---|
| send_email | Simulated email operation |
| read_file | Simulated file-reading operation |

The project currently demonstrates security decisions
without executing actual external tools.

## 9. Remaining Gateway and Policy Integration

The existing integration flow provides common interfaces
for connecting the remaining modules.

### Gateway

The Gateway module should:

- Receive and validate incoming tool requests.
- Authenticate requesting agents.
- Reuse shared authentication and kill-switch state.
- Coordinate registry, provenance, policy and approval checks.
- Return structured decisions.
- Record security events.
- Prepare MCP and HTTP tool communication.

### Policy Engine

The Policy Engine should replace the temporary policy rules
and provide structured decisions for:

- allow
- deny
- require_approval

It should evaluate the five assigned risk factors:

- Reversibility
- Blast radius
- Evidence confidence
- Legal weight
- Input trust

Risk weights and thresholds require agreement with the
project lead.

## 10. Current Limitations

This project is a Phase One development demonstration.

- Authentication uses an in-memory development stub.
- Reviewer identities are self-reported.
- Kill-switch states do not persist across restarts.
- Actual Keycloak and Vault/OpenBao integrations are pending.
- The policy logic is temporary.
- Gateway and MCP adapter integration is pending.
- Actual external tool execution is not implemented.
- SQLite is used for local approval testing.
- PostgreSQL integration has not been tested.
- The audit hash chain cannot detect every possible
  modification without an independently trusted checkpoint.
- The Registry SBOM describes the original registry
  development environment.

Further security testing and production infrastructure
are required before any real deployment.

## 11. GitHub Contribution Workflow

The main branch is the shared default branch.

Contributors should pull the latest changes from main
before starting their development work.

```cmd
git switch main
git pull --ff-only origin main
```

Temporary feature branches may be created for development.

```cmd
git switch -c feature/module-name
```

Changes should be tested and reviewed before merging
into main.

Do not commit:

- Passwords or API keys
- Virtual environments
- node_modules
- Local databases
- Generated audit logs
- Python cache files

## 12. Original Module References

- Aryan — 8213423
- Vanshika — 1ce42df
- Tripti — eb46e7c
- Ruchika — b945a08

Original module tests are retained alongside the additional
identity and combined integration tests.

## Current Project Status

Five of the seven Phase One modules have been assembled
and tested in the development workflow.

The remaining Gateway and Policy Engine implementation
and integration are in progress.

Final seven-module verification will be performed once all
components are available.
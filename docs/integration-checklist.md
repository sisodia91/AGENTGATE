# Phase One verification and outstanding work

This record covers the repaired copy of main. Verified on Linux with Python 3.12: all 162 Python tests passed with Redis enabled, all five OPA tests passed, and the frontend production build succeeded. The Python suite emitted two upstream warnings from Starlette TestClient and MCP settings. Windows startup commands are in the root README. The synthetic workflow has no external email or filesystem effects.

| Check | Evidence |
|---|---|
| Python regression suite | Run python -m pytest -q from the root. Set RUN_REDIS_TESTS=1 with an isolated local Redis instance to include persistence and session-isolation tests. |
| Policy syntax and rules | OPA 1.5.1 strict check and five Rego tests, including threshold boundaries. |
| Browser application | npm ci and npm run build succeeded. Chromium used the built dashboard to approve one request and deny another. |
| End-to-end request | A live loopback Gateway used OPA, Redis, SQLite and the approval service. The allowed file fixture returned text, the disallowed path returned a denial, an approved email reached the in-memory MCP adapter, and a denied email never did. |
| Integrity and failure handling | Python tests cover parallel audit appends, invalid arguments and identity, expiry, stopped agents, invalid approval results, OPA errors and Redis failures during review. |

## Issue handoff

| Issue | Status in this copy |
|---|---|
| #1 registry and repository | Contribution guide, five shared docs, deploy directory and dependency files updated. Authorized GitHub administrators still need to verify branch protection, collaborator handles and invitations. |
| #2 identity | The token store rejects non-string inputs with AuthenticationError. |
| #3 kill switch | Operator interface draft and status report are included. OIDC role and scope mapping remains a team decision. |
| #4 provenance | Examples cover all five labels. Contracts, Redis selection, session validation and deny-on-failure are included. |
| #5 approvals | Timeout field, reviewer entry, response mapping, unknown ID responses, dependency and stale backup are addressed. |
| #6 approvals docs and tests | Setup, endpoint and evidence contracts, timeout behavior and focused API tests are included. |
| #7 audit | Local writers share a file lock through verification and append. Relative document links, vocabulary comment and pytest-asyncio configuration updated. |
| #9 integration | The local Gateway and two policy evaluators are wired into the shared decision flow. The risk settings are proposals awaiting project-lead approval. No remote pull request was needed to run this copy. |

## Deployment decisions

Final risk settings require the project lead. Production reviewer authentication, remote tool credentials, persistent kill-switch administration and shared identity/session state are outside this local demonstration. PostgreSQL deployment and multi-host behavior have not been verified.

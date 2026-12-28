# Human approvals

From the project root install requirements.txt. Start the API with `python -m uvicorn approvals.backend.main:app --host 127.0.0.1 --port 8001`. DATABASE_URL defaults to sqlite:///./approvals.db. For PostgreSQL, supply a postgresql:// connection URL through the environment. In approvals/frontend run `npm ci --include=dev` then `npm run dev -- --host 127.0.0.1 --port 5173 --strictPort`. VITE_API_URL defaults to http://127.0.0.1:8001. See /docs on the backend for interactive schemas.

| Route | Contract |
|---|---|
| POST /approvals | Provide title, description, requested_by, action_type and evidence. Optional risk_level defaults to medium. timeout_minutes defaults to 30 and accepts 1–10080. Returns 201 with a pending request and its UUID. |
| GET /approvals | Lists requests and their evidence. Each has a nullable result. Final results include reviewer, decision and comments. |
| GET /approvals/{id} | Returns request, evidence and nullable result. Unknown IDs return 404. |
| POST /approvals/{id}/decision | Provide decision (approved or denied), a nonblank reviewer and optional comments. Unknown IDs return 404, invalid reviewer names return 422, and a repeat or late submission returns 400. |
| GET /activity | Lists creation and decision events. |

Evidence requires summary, source and risk_reason. affected_resources is an optional list of strings. supporting_data is an optional object. Omitted collections are empty. Use mock data for this local service. Never include passwords, bearer tokens or credentials.

A pending request becomes approved or denied. A timeout is represented as denied with reviewer SYSTEM and a timeout comment. timed_out is a reason for denial, with no separate stored status. The expiry worker and reads enforce the deadline. Gateway accepts only a matching approved result.

Run `python -m pytest tests/unit/approvals tests/integration -q` from the repository root.

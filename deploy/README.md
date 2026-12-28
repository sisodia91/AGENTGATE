# Local service layout

Use the root README for Windows commands. Gateway binds to 127.0.0.1:8000, approvals to 127.0.0.1:8001, and Vite to 127.0.0.1:5173. Start the approvals service before using the human-review path. Redis and OPA are optional local dependencies. The browser calls the approvals service directly. Keep these development services on loopback.

Use a writable directory for SQLite and the audit file with its sidecar lock. The local run uses one Gateway process because tokens, registered sessions and stop states are process-local. Multi-host deployment requires shared authenticated state, authenticated reviewers, persistent audit storage and approved risk settings.

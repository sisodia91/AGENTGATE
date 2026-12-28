# Out-of-band control interface draft

The current KillSwitch Python service supports stop_agent, resume_agent, stop_all, resume_all and get_state. StopState holds is_stopped and reason. A global stop takes precedence. Resuming globally preserves per-agent stops. Gateway checks before evaluation and again after review.

The following routes are a proposal for a separate operator service. The local demo does not expose these routes.

| Proposed operator route | Body | Result |
|---|---|---|
| PUT /admin/stops/global | {"reason":"maintenance"} | 200 with active state and reason |
| DELETE /admin/stops/global | none | 200 with updated global state |
| PUT /admin/stops/agents/{id} | {"reason":"review"} | 200 with updated agent stop |
| DELETE /admin/stops/agents/{id} | none | 200 with remaining effective state |
| GET /admin/stops/agents/{id} | none | 200 with effective state and reason |

Use separate operator credentials with an explicitly authorized stop-management scope. Reject unauthenticated requests with 401 and unauthorized operators with 403. Return 404 for unknown agents and 422 for missing reasons. Persist changes before acknowledging them, audit operator identity and reason, and deny tool execution when authoritative stop state cannot be read. Shared persistence and operator authentication remain open for deployment.

The development identity carries agent_id, subject and expires_at. Role, scope and trust-level claims require the identity and policy owners to agree on the OIDC claim mapping. Callers cannot supply their own trusted claims.

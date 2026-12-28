# Integration contracts

The local Gateway accepts POST /v1/tool-calls with a development bearer token, agent_id, session_id, tool_name and arguments. Session ownership, registered endpoints, manifests and risk factors come from server-side data. Tool arguments must match the registered manifest. The Gateway responds with request_id, decision, reason, simulated and output. HTTP 200 can carry a policy denial. Invalid request envelopes return 422. A failed post-allow fixture call returns 502.

## Session labels

Trusted producers use add_label(ProvenanceLabel). get_labels(session_id) returns a list with no ordering guarantee. clear_session(session_id) removes that session’s labels and returns a count. The session owner should clear labels when its workflow ends, after pending reviews finish. External clients have no write or clear route. The demo uses an in-memory store by default. For gateway.server set AGENTGATE_REDIS_URL and optionally AGENTGATE_REDIS_PREFIX. The default prefix is agentgate:provenance. Redis connection and command failures or invalid label data result in denial, including during the post-review check. Use nonblank session IDs without colons for the Redis backend.

## Decisions and audit

Policy returns allow, deny or require_approval. The Gateway waits up to the approval deadline and validates the request, reviewer and evidence before a final allow. The audit log records the review requirement and final decision under the same request_id. The append lock covers verification and writing on a shared local filesystem. An audit write failure stops dispatch.

[Approval payloads](../approvals/README.md) · [Policy settings](../policy/docs/scoring_proposal.md) · [Kill-switch draft](../identity/kill_switch_interface.md)

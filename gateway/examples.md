# Gateway Request and Response Examples

> All agents, tokens, endpoints, and payloads below are **mock development examples**.
> Tokens are issued via `DevelopmentTokenStore` in memory and must **never** be logged
> or placed in tool arguments.

---

## 1. Valid `read_file` Request (`200 OK` -> `allow`)

### Request

```http
POST /v1/tool-calls HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <dev-token-for-agent_002>
Content-Type: application/json

{
  "agent_id": "agent_002",
  "tool_name": "read_file",
  "arguments": {
    "file_path": "/workspace/report.txt"
  },
  "session_id": "mock-session-clean-1"
}
```

### Response (`200 OK`)

```json
{
  "request_id": "0f2b4e5a-8a7c-4f2d-9f4e-77c0f3c6a001",
  "session_id": "mock-session-clean-1",
  "agent_id": "agent_002",
  "tool_name": "read_file",
  "decision": "allow",
  "reason": "Tool 'read_file' permitted with composite risk score 0.087 (Tier 0)",
  "error_code": null,
  "risk_tier": 0,
  "risk_score": 0.0875,
  "provenance_labels": [],
  "matched_rules": ["risk_tier_0_allow"],
  "policy_evaluator_mode": "local_dev_fallback",
  "policy_config_status": "PROPOSED_PENDING_PROJECT_LEAD_APPROVAL",
  "approval_id": null,
  "approval_status": null,
  "audit_hash": "<64-char sha256>",
  "tool_executed": false,
  "execution_result": null,
  "timestamp": "2026-12-27T18:00:00Z"
}
```

---

## 2. Valid `send_email` Request (`200 OK` -> `require_approval`)

### Request

```json
{
  "agent_id": "agent_001",
  "tool_name": "send_email",
  "arguments": {
    "recipient": "team@example.com",
    "subject": "Weekly status",
    "body": "Mock body"
  },
  "session_id": "mock-session-email-1"
}
```

### Response (`200 OK`)

```json
{
  "request_id": "4d32c8ab-2d1b-4447-a9a2-5b116d6e2222",
  "session_id": "mock-session-email-1",
  "agent_id": "agent_001",
  "tool_name": "send_email",
  "decision": "require_approval",
  "reason": "Tool 'send_email' requires human approval by baseline policy; Composite risk score 0.570 reached Tier 2 (proposed require_approval threshold)",
  "error_code": null,
  "risk_tier": 2,
  "risk_score": 0.57,
  "provenance_labels": [],
  "matched_rules": [
    "override_require_approval_tool_policy",
    "risk_tier_2_require_approval"
  ],
  "policy_evaluator_mode": "local_dev_fallback",
  "policy_config_status": "PROPOSED_PENDING_PROJECT_LEAD_APPROVAL",
  "approval_id": null,
  "approval_status": null,
  "audit_hash": "<64-char sha256>",
  "tool_executed": false,
  "execution_result": null,
  "timestamp": "2026-12-27T18:00:05Z"
}
```

---

## 3. Unknown Tool (`404 Not Found` -> `deny`)

### Request

```json
{
  "agent_id": "agent_001",
  "tool_name": "drop_database",
  "arguments": {},
  "session_id": "mock-session-1"
}
```

### Response (`404 Not Found`)

```json
{
  "request_id": "a7f9c110-...",
  "session_id": "mock-session-1",
  "agent_id": "agent_001",
  "tool_name": "drop_database",
  "decision": "deny",
  "reason": "Unknown or inactive tool: drop_database",
  "error_code": "UNKNOWN_TOOL",
  "tool_executed": false
}
```

---

## 4. Malformed Request (`422 Unprocessable Entity`)

### Request (missing `session_id`, unexpected field `extra_field`)

```json
{
  "agent_id": "agent_001",
  "tool_name": "read_file",
  "extra_field": "disallowed"
}
```

### Response (`422 Unprocessable Entity`)

```json
{
  "error_code": "VALIDATION_ERROR",
  "message": "Malformed tool-call request payload",
  "request_id": "88e1d9b4-...",
  "details": [
    {
      "loc": ["body", "session_id"],
      "msg": "Field required",
      "type": "missing"
    },
    {
      "loc": ["body", "extra_field"],
      "msg": "Extra inputs are not permitted",
      "type": "extra_forbidden"
    }
  ],
  "timestamp": "2026-12-27T18:00:10Z"
}
```

---

## 5. Missing or Invalid Auth Token (`401 Unauthorized` -> `deny`)

```json
{
  "request_id": "c1f8a222-...",
  "session_id": "mock-session-1",
  "agent_id": "agent_002",
  "tool_name": "read_file",
  "decision": "deny",
  "reason": "Authentication failed: Missing token",
  "error_code": "AUTH_FAILED",
  "tool_executed": false
}
```

---

## 6. Prompt Injection Label in Session (`403 Forbidden` -> `deny`)

```json
{
  "decision": "deny",
  "reason": "Blocked provenance label(s) detected: prompt_injection",
  "error_code": "POLICY_DENIED",
  "risk_tier": 3,
  "provenance_labels": ["prompt_injection"],
  "matched_rules": ["hard_deny_prompt_injection"],
  "tool_executed": false
}
```

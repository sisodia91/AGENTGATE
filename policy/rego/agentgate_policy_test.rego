package agentgate.policy_test

import rego.v1

import data.agentgate.policy

test_allow_clean_read_file if {
	out := policy.result with input as {
		"agent_id": "agent_002",
		"tool": "read_file",
		"arguments": {"file_path": "/workspace/report.txt"},
		"session_id": "sess-clean-1",
		"metadata": {
			"provenance_labels": [],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": false,
			"risk_factors": {},
		},
	}
	out.decision == "allow"
	out.risk_tier == 0
	out.hard_override == false
}

test_require_approval_for_send_email_clean if {
	out := policy.result with input as {
		"agent_id": "agent_001",
		"tool": "send_email",
		"arguments": {"recipient": "team@example.com", "subject": "Update", "body": "Mock"},
		"session_id": "sess-email-1",
		"metadata": {
			"provenance_labels": [],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": true,
			"risk_factors": {},
		},
	}
	out.decision == "require_approval"
	out.risk_tier == 2
	out.hard_override == true
}

test_require_approval_for_tainted_read_file if {
	out := policy.result with input as {
		"agent_id": "agent_002",
		"tool": "read_file",
		"arguments": {"file_path": "/workspace/report.txt"},
		"session_id": "sess-tainted-1",
		"metadata": {
			"provenance_labels": ["external_content"],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": false,
			"risk_factors": {},
		},
	}
	out.decision == "require_approval"
	"override_require_approval_tainted_session" in out.matched_rules
}

test_deny_prompt_injection_even_on_read_file if {
	out := policy.result with input as {
		"agent_id": "agent_002",
		"tool": "read_file",
		"arguments": {"file_path": "/workspace/report.txt"},
		"session_id": "sess-inj-1",
		"metadata": {
			"provenance_labels": ["prompt_injection"],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": false,
			"risk_factors": {},
		},
	}
	out.decision == "deny"
	out.hard_override == true
	out.risk_tier == 3
	"hard_deny_prompt_injection" in out.matched_rules
}

test_deny_unknown_tool if {
	out := policy.result with input as {
		"agent_id": "agent_001",
		"tool": "drop_database",
		"arguments": {},
		"session_id": "sess-unknown-1",
		"metadata": {
			"provenance_labels": [],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": false,
			"is_external_action": true,
			"risk_factors": {},
		},
	}
	out.decision == "deny"
	out.hard_override == true
	"hard_deny_unknown_tool" in out.matched_rules
}

test_deny_kill_switch_active if {
	out := policy.result with input as {
		"agent_id": "agent_002",
		"tool": "read_file",
		"arguments": {"file_path": "/workspace/report.txt"},
		"session_id": "sess-kill-1",
		"metadata": {
			"provenance_labels": [],
			"identity_verified": true,
			"kill_switch_active": true,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": false,
			"risk_factors": {},
		},
	}
	out.decision == "deny"
	out.hard_override == true
	"hard_deny_kill_switch_active" in out.matched_rules
}

test_deny_unverified_identity if {
	out := policy.result with input as {
		"agent_id": "agent_002",
		"tool": "read_file",
		"arguments": {"file_path": "/workspace/report.txt"},
		"session_id": "sess-auth-1",
		"metadata": {
			"provenance_labels": [],
			"identity_verified": false,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": false,
			"risk_factors": {},
		},
	}
	out.decision == "deny"
	"hard_deny_identity_unverified" in out.matched_rules
}

test_deny_critical_risk_score if {
	out := policy.result with input as {
		"agent_id": "agent_001",
		"tool": "send_email",
		"arguments": {"recipient": "external@example.com", "subject": "Confidential", "body": "Mock"},
		"session_id": "sess-critical-1",
		"metadata": {
			"provenance_labels": ["external_content"],
			"identity_verified": true,
			"kill_switch_active": false,
			"registry_verified": true,
			"tool_registered": true,
			"is_external_action": true,
			"risk_factors": {
				"reversibility_risk": 1.0,
				"blast_radius_risk": 1.0,
				"evidence_confidence": 0.1,
				"legal_weight_risk": 1.0,
				"input_trust": 0.1,
			},
		},
	}
	out.decision == "deny"
	out.risk_tier == 3
	out.risk_score >= 0.75
}

package agentgate.policy

import rego.v1

# Draft AgentGate Phase One Rego Policy
# Owner: Satya (implemented by Archit / arcgod-design)
#
# WARNING: Weights, thresholds, and tool baselines loaded from
# data.agentgate.config are PROPOSED DEFAULTS pending project-lead approval.
# Do NOT treat as approved production policy.

cfg := data.agentgate.config

tool_cfg := cfg.known_tools[input.tool] if {
	object.get(cfg.known_tools, input.tool, null) != null
} else := null

# ---------------------------------------------------------------------------
# Hard overrides (non-compensatory, fail-closed -> deny)
# ---------------------------------------------------------------------------

meta := object.get(input, "metadata", {})

hard_deny_rules contains "hard_deny_identity_unverified" if {
	object.get(meta, "identity_verified", true) == false
}

hard_deny_rules contains "hard_deny_kill_switch_active" if {
	object.get(meta, "kill_switch_active", false) == true
}

hard_deny_rules contains "hard_deny_registry_unverified" if {
	object.get(meta, "registry_verified", true) == false
}

hard_deny_rules contains "hard_deny_unknown_tool" if {
	object.get(meta, "tool_registered", true) == false
}

hard_deny_rules contains "hard_deny_unknown_tool" if {
	tool_cfg == null
}

blocked_labels := [label |
	some label in object.get(meta, "provenance_labels", [])
	label in cfg.hard_override_labels
]

hard_deny_rules contains "hard_deny_prompt_injection" if {
	count(blocked_labels) > 0
}

# ---------------------------------------------------------------------------
# Five-factor risk calculation (0.0 = low risk, 1.0 = high risk)
# ---------------------------------------------------------------------------

explicit_factors := object.get(meta, "risk_factors", {})
baseline_factors := object.get(tool_cfg, "baseline_risk_factors", {}) if {
	tool_cfg != null
} else := {}

pick_factor(name, default_val) := v if {
	v := object.get(explicit_factors, name, null)
	is_number(v)
} else := v if {
	v := object.get(baseline_factors, name, null)
	is_number(v)
} else := default_val

raw_reversibility := pick_factor("reversibility_risk", null)
raw_blast_radius := pick_factor("blast_radius_risk", null)
raw_evidence_confidence := pick_factor("evidence_confidence", null)
raw_legal_weight := pick_factor("legal_weight_risk", null)
raw_input_trust_base := pick_factor("input_trust", null)

matching_trust_caps := [cap |
	some label in object.get(meta, "provenance_labels", [])
	cap := object.get(cfg.provenance_input_trust_caps, label, null)
	is_number(cap)
]

raw_input_trust := min(matching_trust_caps) if {
	count(matching_trust_caps) > 0
	is_number(raw_input_trust_base)
	min(matching_trust_caps) < raw_input_trust_base
} else := min(matching_trust_caps) if {
	count(matching_trust_caps) > 0
	not is_number(raw_input_trust_base)
} else := raw_input_trust_base

reversibility_risk := raw_reversibility if {
	is_number(raw_reversibility)
} else := cfg.missing_factor_risk_defaults.reversibility

blast_radius_risk := raw_blast_radius if {
	is_number(raw_blast_radius)
} else := cfg.missing_factor_risk_defaults.blast_radius

evidence_confidence_risk := 1.0 - raw_evidence_confidence if {
	is_number(raw_evidence_confidence)
} else := cfg.missing_factor_risk_defaults.evidence_confidence

legal_weight_risk := raw_legal_weight if {
	is_number(raw_legal_weight)
} else := cfg.missing_factor_risk_defaults.legal_weight

input_trust_risk := 1.0 - raw_input_trust if {
	is_number(raw_input_trust)
} else := cfg.missing_factor_risk_defaults.input_trust

raw_composite := (
	(reversibility_risk * cfg.weights.reversibility) +
	(blast_radius_risk * cfg.weights.blast_radius) +
	(evidence_confidence_risk * cfg.weights.evidence_confidence) +
	(legal_weight_risk * cfg.weights.legal_weight) +
	(input_trust_risk * cfg.weights.input_trust)
)

risk_score := 1.0 if {
	raw_composite > 1.0
} else := 0.0 if {
	raw_composite < 0.0
} else := raw_composite

risk_tier := 3 if {
	risk_score >= cfg.tier_thresholds.tier_3_min
} else := 2 if {
	risk_score >= cfg.tier_thresholds.tier_2_min
} else := 1 if {
	risk_score >= cfg.tier_thresholds.tier_1_min
} else := 0

suggested_decision := object.get(cfg.tier_decisions, sprintf("%d", [risk_tier]), "deny")

# ---------------------------------------------------------------------------
# Approval overrides (taint labels or always-review baseline tools)
# ---------------------------------------------------------------------------

taint_labels := [label |
	some label in object.get(meta, "provenance_labels", [])
	label in cfg.taint_labels_forcing_approval
]

is_external := true if {
	object.get(meta, "is_external_action", false) == true
} else := true if {
	tool_cfg != null
	object.get(tool_cfg, "is_external_action", false) == true
} else := false

require_approval_on_taint := true if {
	tool_cfg != null
	object.get(tool_cfg, "require_approval_on_any_taint", true) == true
} else := false

approval_rules contains "override_require_approval_tainted_session" if {
	count(taint_labels) > 0
	is_external == true
}

approval_rules contains "override_require_approval_tainted_session" if {
	count(taint_labels) > 0
	require_approval_on_taint == true
}

approval_rules contains "override_require_approval_tool_policy" if {
	tool_cfg != null
	object.get(tool_cfg, "always_require_approval", false) == true
}

approval_rules contains sprintf("risk_tier_%d_require_approval", [risk_tier]) if {
	suggested_decision == "require_approval"
}

has_approval_override if {
	"override_require_approval_tainted_session" in approval_rules
}

has_approval_override if {
	"override_require_approval_tool_policy" in approval_rules
}

# ---------------------------------------------------------------------------
# Final decision (fail-closed default: deny)
# ---------------------------------------------------------------------------

default decision := "deny"

decision := "deny" if {
	count(hard_deny_rules) > 0
} else := "deny" if {
	suggested_decision == "deny"
} else := "require_approval" if {
	count(approval_rules) > 0
} else := "allow" if {
	suggested_decision == "allow"
}

result := {
	"decision": "deny",
	"reason": sprintf("Hard deny override triggered: %s", [concat(", ", sort(hard_deny_rules))]),
	"risk_tier": 3,
	"risk_score": risk_score,
	"matched_rules": sort(hard_deny_rules),
	"hard_override": true,
	"hard_override_reason": sprintf("Hard deny override triggered: %s", [concat(", ", sort(hard_deny_rules))]),
	"config_status": cfg.status,
	"evaluator_mode": "opa",
	"open_decisions": cfg.open_decisions,
} if {
	count(hard_deny_rules) > 0
} else := {
	"decision": "deny",
	"reason": sprintf("Composite risk score %.3f reached Tier %d (proposed deny threshold)", [risk_score, risk_tier]),
	"risk_tier": risk_tier,
	"risk_score": risk_score,
	"matched_rules": [sprintf("risk_tier_%d_deny", [risk_tier])],
	"hard_override": false,
	"hard_override_reason": null,
	"config_status": cfg.status,
	"evaluator_mode": "opa",
	"open_decisions": cfg.open_decisions,
} if {
	suggested_decision == "deny"
} else := {
	"decision": "require_approval",
	"reason": sprintf("Approval required: %s", [concat(", ", sort(approval_rules))]),
	"risk_tier": risk_tier,
	"risk_score": risk_score,
	"matched_rules": sort(approval_rules),
	"hard_override": has_approval_override,
	"hard_override_reason": sprintf("Approval override triggered: %s", [concat(", ", sort(approval_rules))]),
	"config_status": cfg.status,
	"evaluator_mode": "opa",
	"requires_approval_reason": sprintf("Approval required: %s", [concat(", ", sort(approval_rules))]),
	"open_decisions": cfg.open_decisions,
} if {
	count(approval_rules) > 0
	has_approval_override
} else := {
	"decision": "require_approval",
	"reason": sprintf("Approval required: %s", [concat(", ", sort(approval_rules))]),
	"risk_tier": risk_tier,
	"risk_score": risk_score,
	"matched_rules": sort(approval_rules),
	"hard_override": false,
	"hard_override_reason": null,
	"config_status": cfg.status,
	"evaluator_mode": "opa",
	"requires_approval_reason": sprintf("Approval required: %s", [concat(", ", sort(approval_rules))]),
	"open_decisions": cfg.open_decisions,
} if {
	count(approval_rules) > 0
} else := {
	"decision": "allow",
	"reason": sprintf("Tool '%s' permitted with composite risk score %.3f (Tier %d)", [input.tool, risk_score, risk_tier]),
	"risk_tier": risk_tier,
	"risk_score": risk_score,
	"matched_rules": [sprintf("risk_tier_%d_allow", [risk_tier])],
	"hard_override": false,
	"hard_override_reason": null,
	"config_status": cfg.status,
	"evaluator_mode": "opa",
	"open_decisions": cfg.open_decisions,
}

package agentgate.policy

import rego.v1

cfg := data.agentgate_demo

score := sum([n |
	some key, weight in cfg.weights
	n := weight * object.get(input.factors, key, cfg.missing)
])

default result := "deny"

result := "allow" if {
	input.blocked == false
	input.needs_review == false
	score < cfg.tiers[0]
}

result := "require_approval" if {
	input.blocked == false
	input.needs_review == true
	score < cfg.tiers[2]
}

result := "require_approval" if {
	input.blocked == false
	input.needs_review == false
	score >= cfg.tiers[0]
	score < cfg.tiers[2]
}

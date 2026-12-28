package agentgate.policy_test

import data.agentgate.policy.result
import rego.v1

test_clean_read if {
	result == "allow" with input as {"blocked": false, "needs_review": false, "factors": data.agentgate_demo.profiles.read_file}
}

test_required_review if {
	result == "require_approval" with input as {"blocked": false, "needs_review": true, "factors": {}}
}

test_blocked if {
	result == "deny" with input as {"blocked": true, "needs_review": false, "factors": {}}
}

test_missing_context if {
	result == "deny" with input as {}
}

uniform(v) := {"irreversibility": v, "blast_radius": v, "evidence_uncertainty": v, "legal_weight": v, "input_distrust": v}

test_tier_boundaries if {
	result == "allow" with input as {"blocked": false, "needs_review": false, "factors": uniform(0.249)}
	result == "require_approval" with input as {"blocked": false, "needs_review": false, "factors": uniform(0.25)}
	result == "require_approval" with input as {"blocked": false, "needs_review": false, "factors": uniform(0.50)}
	result == "deny" with input as {"blocked": false, "needs_review": true, "factors": uniform(0.75)}
}

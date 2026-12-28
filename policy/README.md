# Policy engine

engine.py provides LocalPolicyEvaluator and OPAPolicyClient. The local Gateway uses LocalPolicyEvaluator by default. With OPA 1.x installed, run these commands from the project root:

```console
opa check --strict policy/rego
opa test policy/rego -v
opa run --server --addr 127.0.0.1:8181 policy/rego/data.json policy/rego/agentgate_policy.rego
```

Set AGENTGATE_OPA_URL=http://127.0.0.1:8181 before starting gateway.server to evaluate through POST /v1/data/agentgate/policy/result. See the [scoring proposal](docs/scoring_proposal.md) for defaults awaiting lead approval.

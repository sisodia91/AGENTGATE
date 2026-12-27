# AgentGate — Policy Engine and Risk Assessment

**Phase One Assigned Owner:** Satya  
**Implemented by:** Archit (`arcgod-design`)  
**Status:** Phase One foundation complete (`local_dev_fallback` tested with `pytest`; Rego policies and `opa test` suite included — **requires OPA binary/Docker to run `opa test` locally**)

> **Important:** Scoring weights, tier thresholds, provenance trust caps, and tool
> baseline profiles in `policy/scoring_config.json` and `policy/rego/data.json`
> are **PROPOSED DEFAULTS ONLY** (`PROPOSED_PENDING_PROJECT_LEAD_APPROVAL`).
> They must be reviewed and signed off by the project lead before production use.

---

## Module Structure

| Path | Responsibility |
|---|---|
| `schemas.py` | Pydantic `PolicyInput`, `PolicyMetadata`, `RiskFactorInput`, `PolicyDecision`, `RiskTier` (`allow` / `deny` / `require_approval`) |
| `scoring_config.json` | Proposed (unapproved) 5-factor weights, thresholds, trust caps, tool baselines, and open decisions |
| `scoring.py` | Transparent, explainable `RiskScorer` with config validation and per-factor breakdown |
| `opa_client.py` | `OPAPolicyClient` (fail-closed HTTP client for live OPA) and clearly labelled `LocalPolicyEvaluator` dev fallback |
| `rego/agentgate_policy.rego` | OPA Rego v1 policy (`package agentgate.policy`) implementing hard overrides and 5-factor scoring |
| `rego/data.json` | OPA data bundle mirroring `scoring_config.json` |
| `rego/agentgate_policy_test.rego` | OPA unit tests covering allow, deny, require_approval, taint, kill switch, auth, unknown tool, and critical score |
| `schemas/policy_input.schema.json` | Exported JSON Schema for `PolicyInput` |
| `schemas/policy_output.schema.json` | Exported JSON Schema for `PolicyDecision` |
| `docs/risk_factors.md` | Five risk-factor definitions, inversion rules, tiers 0–3, hard overrides, and worked examples |
| `docs/scoring_proposal.md` | Formula proposal, draft parameters, and open decisions table for the project lead |
| `requirements.txt` | Module Python dependencies |

---

## Setup & Installation

From the repository root:

```powershell
python -m pip install -r policy/requirements.txt
```

### Decision Names (aligned with Audit)

Output `decision` matches `audit.schema.VALID_DECISIONS`:

- `allow`
- `deny`
- `require_approval`

---

## Local OPA Development & Testing Workflow

Requires **OPA >= 0.59 / 1.x** (`import rego.v1` syntax).

### Option A — Local OPA binary

Download the official OPA binary for your OS from the Open Policy Agent releases
page and put `opa` on your `PATH`, then run:

```powershell
opa version
opa check --strict policy/rego/agentgate_policy.rego policy/rego/agentgate_policy_test.rego
opa test policy/rego -v
```

Start a local OPA server for Gateway integration:

```powershell
opa run --server --addr 127.0.0.1:8181 policy/rego/agentgate_policy.rego policy/rego/data.json
```

Test with `curl` (example clean `read_file`):

```powershell
curl -X POST http://127.0.0.1:8181/v1/data/agentgate/policy/result `
  -H "Content-Type: application/json" `
  -d '{"input":{"agent_id":"agent_002","tool":"read_file","arguments":{"file_path":"/workspace/a.txt"},"session_id":"s1","metadata":{"provenance_labels":[],"identity_verified":true,"kill_switch_active":false,"registry_verified":true,"tool_registered":true,"is_external_action":false,"risk_factors":{}}}}'
```

### Option B — Docker

```powershell
docker run --rm -v "${PWD}/policy/rego:/policy:ro" openpolicyagent/opa:latest test /policy -v
```

Start OPA server in Docker:

```powershell
docker run --rm -p 127.0.0.1:8181:8181 -v "${PWD}/policy/rego:/policy:ro" `
  openpolicyagent/opa:latest run --server --addr 0.0.0.0:8181 /policy/agentgate_policy.rego /policy/data.json
```

---

## Python Unit Tests (no OPA binary required)

```powershell
python -m pytest tests/unit/policy -v
```

The Python suite tests:

- `PolicyInput` / `PolicyDecision` validation and JSON Schema compatibility
- `RiskScorer` math, factor inversions (`evidence_confidence`, `input_trust`), provenance trust caps, missing-factor conservative defaults, and invalid config rejection
- `LocalPolicyEvaluator` (**development-only fallback**) for permitted, prohibited, approval-required, hard-override, and critical-score scenarios
- `OPAPolicyClient` request formatting, response parsing, and fail-closed `deny` behavior on outages or malformed responses (via `httpx.MockTransport`)
- Drift check ensuring `policy/rego/data.json` matches `policy/scoring_config.json`

---

## Honest Limitations & Status

- `opa` CLI was **not installed** in the development environment where this module
  was authored; `opa check` / `opa test` must be run once OPA or Docker image
  `openpolicyagent/opa` is available (documented above).
- `LocalPolicyEvaluator` is a **clearly labelled development fallback** and must
  not replace a live OPA PDP in production.
- All numeric weights, thresholds, trust caps, and tool baselines are **proposed
  defaults pending project-lead approval** (see `docs/scoring_proposal.md`).
- Integration into `integration/flow.py` is owned by the Integration Team
  (Aryan, Sagar, Vanshika).

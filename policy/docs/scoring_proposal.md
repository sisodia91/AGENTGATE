# Transparent Scoring Proposal & Open Decisions

> **WARNING:** All numerical values in `policy/scoring_config.json` and
> `policy/rego/data.json` are **PROPOSED DEFAULTS ONLY**. Per Phase One task
> allocation instructions, no unprovided weights or thresholds may be assumed as
> approved production values.

---

## 1. Proposed Formula

Given normalized factor risk scores $r_i \in [0, 1]$ and non-negative weights
$w_i$ summing to $1.0$:

$$\text{composite\_risk} = \text{clamp}_{[0,1]}\left(\sum_{i=1}^{5} w_i \cdot r_i\right)$$

Hard overrides are evaluated **before** and **independently of** the composite
score so critical violations (`prompt_injection`, unverified identity, active
kill switch, unknown tool, failed registry/manifest verification) cannot be
masked by low scores in other dimensions.

Why a weighted linear sum + hard overrides?
- **Transparent and auditable:** every `PolicyDecision` includes the exact
  per-factor `raw_value`, `risk_score`, `weight`, and `weighted_contribution`.
- **Reproducible in Rego and Python:** OPA evaluates the identical formula
  without external ML dependencies or opaque weights.
- **Safe under missing data:** omitted signals trigger explicit conservative
  defaults (`used_default: true`) instead of silently scoring zero.

---

## 2. Proposed Starting Configuration (Needs Project-Lead Sign-Off)

| Parameter | Proposed Draft Value | Status |
|---|---|---|
| `reversibility` weight | `0.25` | Pending approval |
| `blast_radius` weight | `0.25` | Pending approval |
| `evidence_confidence` weight | `0.15` | Pending approval |
| `legal_weight` weight | `0.20` | Pending approval |
| `input_trust` weight | `0.15` | Pending approval |
| Tier 0 -> Tier 1 cutoff (`tier_1_min`) | `0.25` | Pending approval |
| Tier 1 -> Tier 2 cutoff (`tier_2_min`) | `0.50` | Pending approval |
| Tier 2 -> Tier 3 cutoff (`tier_3_min`) | `0.75` | Pending approval |
| Tier 0 decision | `allow` | Pending approval |
| Tier 1 decision | `allow` | Pending approval |
| Tier 2 decision | `require_approval` | Pending approval |
| Tier 3 decision | `deny` | Pending approval |
| Missing-factor conservative risk default | `0.50` per factor | Pending approval |

---

## 3. Open Decisions Required from the Project Lead

| # | Decision Needed | Options / Trade-offs | Current Draft Assumption |
|---|---|---|---|
| OD-1 | Final weights for the 5 risk factors | Equal (`0.20` each) vs impact-weighted (`0.25/0.25/0.15/0.20/0.15`) vs legal-heavy | `0.25 / 0.25 / 0.15 / 0.20 / 0.15` |
| OD-2 | Final tier thresholds (`tier_1_min`, `tier_2_min`, `tier_3_min`) | Stricter cutoffs reduce false-allows (more approvals); looser cutoffs reduce friction | `0.25 / 0.50 / 0.75` |
| OD-3 | Tier 1 default decision | `allow` (with audit trail) vs `require_approval` | `allow` |
| OD-4 | Tier 3 default decision | Automatic `deny` vs `require_approval` by senior security lead | `deny` |
| OD-5 | Missing risk metadata handling | Conservative score default (`0.50` / `0.70`) vs forced `require_approval` vs `deny` | `0.50` risk default, flagged in `missing_factors` |
| OD-6 | Provenance `input_trust` caps per category | Confirm caps for `prompt_injection`, `unknown`, `untrusted_tool_output`, `untrusted_user_input`, `external_content` | `0.0 / 0.1 / 0.2 / 0.3 / 0.3` |
| OD-7 | Sensitive path rules for `read_file` | Define denylist/approval patterns (e.g., `.env`, private keys, `/etc/passwd`, credentials) | Not enforced yet; tracked here |
| OD-8 | Baseline factor profiles for future tools | Agree baseline scores whenever new tools are added to `registry/` | Only `read_file` and `send_email` defined |
| OD-9 | Decision vocabulary sign-off with Audit owner | `audit/schema.py` marks `VALID_DECISIONS = ("allow", "deny", "require_approval")` pending policy owner confirmation | **Confirmed aligned:** `allow`, `deny`, `require_approval` |
| OD-10 | OPA outage behavior | Fail-closed (`deny`) vs degraded fallback to `LocalPolicyEvaluator` | Fail-closed (`deny`) in `OPAPolicyClient` |

---

## 4. Alternative Considered

- **Pure max-of-factors rule** (`max(r_i)`): safer against single-factor spikes,
  but cannot distinguish a 1-high-factor action from a 5-high-factor action.
- **Hybrid recommended for Phase Two:** keep weighted linear sum for
  interpretability **plus** hard overrides (and optionally a project-lead-approved
  per-factor ceiling such as `legal_weight_risk >= 0.9 -> require_approval/deny`).

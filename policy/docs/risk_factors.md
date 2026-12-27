# AgentGate Five Risk Factors

> **Status:** Phase One draft definition. Exact scoring weights, tier thresholds,
> and baseline tool scores are **PROPOSED ONLY** and require project-lead approval
> before production deployment (see [scoring_proposal.md](scoring_proposal.md)).

Every tool request evaluated by the Policy Engine is assessed across five
normalized risk factors in the range `[0.0, 1.0]`, where **`0.0` = lowest risk**
and **`1.0` = highest risk** after normalization.

---

## 1. Factor Definitions

| Factor | Input field | Directionality | Risk = `0.0` | Risk = `1.0` |
|---|---|---|---|---|
| **Reversibility** | `reversibility_risk` | Direct | Trivially reversible or read-only (`read_file` on non-sensitive doc) | Completely irreversible external action (sending external email, deleting production data) |
| **Blast radius** | `blast_radius_risk` | Direct | Single isolated local item or sandbox object | Org-wide, multi-customer, external recipient, or production infrastructure impact |
| **Evidence confidence** | `evidence_confidence` | **Inverted** (`1.0 - value`) | Strong, verified evidence supports the request (`confidence = 1.0` -> risk `0.0`) | No supporting evidence or conflicting context (`confidence = 0.0` -> risk `1.0`) |
| **Legal weight** | `legal_weight_risk` | Direct | No regulatory, contractual, financial, or PII exposure | High statutory/regulatory exposure, binding external commitment, or regulated PII/secret data |
| **Input trust** | `input_trust` | **Inverted** (`1.0 - value`) | Fully trusted, verified internal input (`trust = 1.0` -> risk `0.0`) | Untrusted external input or prompt injection (`trust = 0.0` -> risk `1.0`) |

> **Why inversion is explicit:** `evidence_confidence` and `input_trust` are
> intuitively "higher is safer" when supplied by upstream systems. Converting them
> explicitly via `1.0 - value` guarantees a consistent composite risk score where
> higher always means riskier.

---

## 2. Provenance Integration (`input_trust` caps)

Session provenance labels produced by Vanshika's `provenance` module cap
`input_trust` before scoring (proposed caps pending project-lead approval):

| Provenance label | Proposed `input_trust` cap | Resulting minimum risk |
|---|---:|---:|
| `prompt_injection` | `0.0` | `1.0` (plus hard `deny` override) |
| `unknown` | `0.1` | `0.9` |
| `untrusted_tool_output` | `0.2` | `0.8` |
| `untrusted_user_input` | `0.3` | `0.7` |
| `external_content` | `0.3` | `0.7` |

If multiple labels exist in a session, the **strictest (lowest)** trust cap applies.

---

## 3. Handling Missing Risk Metadata

Missing signals must **never** silently default to `0.0` (zero risk).

- If an explicit signal is absent, the scorer first checks the registered tool's
  draft baseline in `policy/scoring_config.json`.
- If still absent (for example, a newly onboarded tool without approved baseline
  scores), the scorer applies the proposed conservative default of `0.50` risk
  and lists that factor inside `missing_factors` and `factor_breakdown[].used_default`.
- Whether unknown/missing metadata should stay `0.50` or escalate directly to
  `require_approval` / `deny` is tracked as an **Open Decision** for the project lead.

---

## 4. Decision Tiers (0 to 3) — Proposed

| Tier | Proposed Score Range | Proposed Default Decision | Meaning |
|---|---|---|---|
| Tier 0 — Low | `[0.00, 0.25)` | `allow` | Routine, low-impact, trusted request |
| Tier 1 — Moderate | `[0.25, 0.50)` | `allow` (open decision) | Permitted with audit logging; confirm if enhanced monitoring or approval is desired |
| Tier 2 — High | `[0.50, 0.75)` | `require_approval` | Routed to human approval service with evidence pack |
| Tier 3 — Critical | `[0.75, 1.00]` | `deny` (open decision) | Blocked automatically unless project lead selects senior-reviewer escalation |

---

## 5. Hard Overrides (Non-Compensatory Rules)

Certain security conditions must **never** be averaged away by a low numeric score:

1. **Identity unverified** (`identity_verified == false`) -> `deny` (Tier 3)
2. **Kill switch active** (`kill_switch_active == true`) -> `deny` (Tier 3)
3. **Registry/manifest unverified** (`registry_verified == false`) -> `deny` (Tier 3)
4. **Unknown / unregistered tool** -> `deny` (Tier 3)
5. **`prompt_injection` provenance label** -> `deny` (Tier 3)
6. **Untrusted provenance label on protected/external tool** -> at least `require_approval`
7. **Baseline always-review tool (`send_email`)** -> at least `require_approval`

---

## 6. Worked Examples (using proposed draft weights)

Draft weights: `reversibility=0.25`, `blast_radius=0.25`, `evidence_confidence=0.15`,
`legal_weight=0.20`, `input_trust=0.15`.

1. **Clean `read_file` (no taint labels):**
   - `0.05×0.25 + 0.10×0.25 + 0.10×0.15 + 0.10×0.20 + 0.10×0.15 = 0.0875`
   - Tier 0 -> **`allow`**
2. **Tainted `read_file` (`external_content` label):**
   - `input_trust` capped at `0.30` -> risk `0.70`
   - `0.05×0.25 + 0.10×0.25 + 0.10×0.15 + 0.10×0.20 + 0.70×0.15 = 0.1775`
   - Numerically Tier 0, lifted by taint override -> **`require_approval`**
3. **Clean `send_email`:**
   - `0.85×0.25 + 0.60×0.25 + 0.35×0.15 + 0.55×0.20 + 0.30×0.15 = 0.5700`
   - Tier 2 -> **`require_approval`**
4. **`send_email` with critical risk inputs (`1.0, 1.0, conf=0.1, 1.0, trust=0.1`):**
   - `0.25 + 0.25 + 0.135 + 0.20 + 0.135 = 0.9700`
   - Tier 3 -> **`deny`**
5. **`read_file` with `prompt_injection` label:**
   - Hard override fires regardless of numeric score -> **`deny`** (Tier 3)

# Development risk settings

Status: PROPOSED_PENDING_PROJECT_LEAD_APPROVAL. Defaults below reproduce the local demo. The project lead still owns final sign-off.

| Decision | Demonstration behavior |
|---|---|
| OD-1 weights | Irreversibility 0.25, blast radius 0.25, evidence uncertainty 0.15, legal weight 0.20, input distrust 0.15. Larger values indicate more risk. |
| OD-2 tiers | Tier 0 below 0.25, tier 1 from 0.25, tier 2 from 0.50, tier 3 from 0.75. |
| OD-3 tier 1 | Require a human review. Tier 2 also requires review. Both decisions are audited. |
| OD-4 tier 3 | Deny. |
| OD-5 missing factor | Substitute 0.50. Unknown tools are rejected. |
| OD-6 provenance | Prompt injection denies. Other categories force review. The configuration gives each category a minimum input-distrust value. |
| OD-7 file paths | Permit only the exact mock fixture demo/readme.txt. All other paths are denied. |
| OD-8 tool profiles | The data file defines server-owned read_file and send_email factors. All emails require review. Register and review additional tools explicitly. |
| OD-10 OPA outage | Deny when configured OPA is unavailable, returns no decision, or returns an unrecognized value. Local evaluation is selected only at startup when no OPA URL is supplied. |

Both evaluators use policy/rego/data.json. Baseline profiles, path rules, label handling and reviewer identity require review before any real tool or external client is connected.

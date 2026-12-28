# Contributing to AgentGate

Branch from current main. Keep each change focused on one module or one integration handoff. Coordinate changes to request fields, decision names and errors with the caller and record them in docs/integration-contracts.md.

Run the Python suite from the root. For dashboard changes, run npm ci and npm run build in approvals/frontend. For policy changes, run the Rego tests and the Python gateway demo. In the pull request, list the behavior changed, the commands run and any outstanding dependencies. Ask the module owner and an integration teammate to review cross-module changes.

GitHub administration belongs to the repository owner. Confirm Ruchika’s and Tripti’s handles before inviting them, then route issues #5–#7. Where the repository plan supports it, require pull requests and at least one approving review for main and disallow force pushes. Confirm rules in GitHub after saving them.

Keep local credentials, databases, virtual environments and audit logs out of commits.

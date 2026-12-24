---
name: contribute
description: Drive Reddington work as a candidate producer through the Tier 1 MCP surface. Never verifies, signs, opens PRs or claims match credit.
---

# /contribute

Use this skill when the operator wants an agent to help produce decompilation
candidates for a registered Reddington project.

## Rules

1. The base client is preferred. Only use this skill when the operator has
   explicitly opted into Tier 1 and supplied a running `reddington-mcp`.
2. Start with `tools/list` and use only the tools it returns (thirteen). Never ask for a
   shell, a broader tool set, authority to verify, or a PR token.
3. Read before writing: `list_projects` -> `read_manifest` -> `get_metrics` ->
   `recall_prior` -> `claim_job` -> `submit_candidate` -> `check_status`.
4. Always pass `project` and `config_hash` together. Do not mix priors, leases
   or rows across projects or config generations.
5. Never put a token, PAT, password or key into a tool argument. If one is
   needed, the operator configures it in the OS keychain for the trusted
   launcher; the agent does not touch it.
6. A queued candidate is only a proposal. Say so explicitly. Do not claim a
   match, a PR or credit - the trusted node re-verifies with the real build
   before anything is accepted.

## Reporting

Report the lease id, row key, score and queued count. If verification is
pending, say "queued for verification" rather than "matched".

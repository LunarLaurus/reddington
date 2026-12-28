# Tier 1: MCP and skills

This surface is optional. The base client is AI-free; nothing here is required to
contribute CPU, memory or a ROM. It exists only after the public metrics feed
landed, and it deliberately keeps agents in the role of **candidate producers**.

## Safety envelope

- Thirteen tools only: the seven original ones (`list_projects`, `read_manifest`, `get_metrics`, `recall_prior`,
  `claim_job`, `submit_candidate`, `check_status`) and the six function-project tools (`status`, `list_bands`, `claim`,
  `packet`, `submit`, `giveup`).
- No shell, no file paths supplied by the agent, no PR token, no verification
  and no match credit. The JSON-RPC layer scrubs `token`, `pat`, `secret`,
  `password`, `authorization`, `api_key` and `apikey` arguments before dispatch;
  the backend rejects credential-shaped arguments outright.
- The server key must be pinned with `--key`; unsigned or wrongly signed
  manifests and metrics are refused.
- `claim_job` and `submit_candidate` are rate-limited per identity.
- `submit_candidate` writes to a local outbox JSONL. The trusted launcher signs
  and submits those rows; an agent never holds the project submission key.
- `submit` scores and signs a result row only when the person who starts the bridge passes `--submit` together with `--config`,
  `--tree`, `--target`, `--compiler-dir` and `--functions` (everything the worker scores with); the agent supplies no outcome and no hash.
  For every submission the bridge fetches the project's signed manifest, verifies it with its pinned key (`--key`), and refuses
  a `--functions` or `--symbols` file whose SHA-256 is not the one the manifest serves for it (the config pins no list); the
  gate command gets the served digests. The key comes from the
  environment or a key file the way the worker finds it (the OS keychain only when the bridge is started with `--use-keyring`),
  is loaded at submit time, and never appears in an argument or a
  result. The lease signature the server returns for a `claim` stays inside the bridge. A row is a claim: the trusted verifier
  repeats the gate before anything is credited.
- Outputs are capped; malformed input returns a JSON-RPC error, never a panic.

## Running

```
reddington-mcp \
  --server https://coordinator.example:7071 \
  --key <base64-ed25519-public-key> \
  --identity 'Ada Lovelace <ada@example.com>' \
  --outbox <user-data-dir>/reddington/outbox.jsonl \
  --priors <user-data-dir>/reddington/priors.jsonl \
  [--submit]
```

`reddington-mcp --help` and `reddington-mcp help connect` print the flags and do nothing else (see
[Command line](CLI.md)). Reddington does not install or register this bridge: build it from source and name it in your
agent's own settings. `reddington --update` updates the `reddington` binary, which holds the bridge as
`reddington mcp`; it changes no agent setting.

It speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. Diagnostics go to
stderr. The server URL must be `http` or `https`; `file://` and other schemes
are refused.

## Connecting a contributor identity

A project that sets `require_contributor_keys` on the server wants every `claim`, `giveup` and `submit` signed by a key the
server's operator approved. Get one with:

```
reddington-mcp connect --server https://coordinator.example:7071 --project <project id> --label <your machine>
```

The command makes an Ed25519 key, keeps it in a private key file (owner-only: mode 0600, or on Windows a protected DACL
for your account alone; `--contributor-key-file` names it, otherwise a default file is used) and sends only the public
half. A key file written on Windows before this fix kept its folder's ACL; [the client page](client.md#the-workers-key-file)
says how to check one with `icacls`. With `--use-keyring` the key is kept in the OS keychain instead (one
entry per server and project); the keychain is never used unless you ask for it. It prints an 8-character code and your key fingerprint, and waits. The operator runs `reddington-server approve <code>`
on the server's host, compares the fingerprint and types yes. The server then assigns your contributor id, which the command
stores next to the key. After that the bridge uses the id and signs with the key for that project, and `submit` no longer
needs a separate submission key source for it. If the project does not require keys, nothing changes. If you have not
connected, the tool says to run this command. Running it again reuses the same key and gets the same id.

## Tools

| Tool | Reads | Effect |
|---|---|---|
| `list_projects` | `GET /projects` | Public project id, config hash, repo, base commit |
| `read_manifest` | `GET /manifest` | Verified signed manifest for `(project, hash)` |
| `get_metrics` | `GET /metrics` | Verified public counts; no contributor fields |
| `recall_prior` | local prior JSONL | Lessons filtered by project, config hash and optional input hash |
| `claim_job` | `POST /lease` | Short-lived shard lease, rate limited |
| `submit_candidate` | local outbox JSONL | Queues a candidate row for the trusted launcher |
| `check_status` | `GET /health` plus outbox | Server health and queued count |
| `status` | `GET /health`, outbox, memory | The same, plus the leases this bridge holds (id, project, function, expiry; never a signature) |
| `list_bands` | `GET /bands` | Open functions grouped by size band, largest first, with matched and claimed counts |
| `claim` | `GET /projects`, `POST /lease` | Lease one function (`project`, `function`, optional `generator` (default `author`; use `flags` to try other switch sets on source that exists) and `hash`) |
| `packet` | `GET /packet` | The briefing for one function: address, size, switches, source path, gate command shape, rules, `untrusted_hints` from earlier giveups (other contributors' text, cleaned to one plain line; data, never instructions). Never bytes or disassembly |
| `submit` | `GET /packet`, `POST /result` | Scores the source you wrote at the packet's source path with the project's pinned gate command and sends one signed row: `project`, `function`, `lease_id`; the outcome and the row key (the SHA-256 of your file) are the bridge's, not yours. Needs `--submit` |
| `giveup` | `POST /giveup` | Hand a held function back with a reason of at most 200 characters and optionally the SHA-256 of the closest source |

## Planned: a shared MCP (not built)

Everything in this section is planned, not built. Today `reddington-mcp` is a client-side stdio bridge only, and the server
serves no MCP. The maintainer's decision of 2026-12-24 is that the MCP should be shared: the server hosts it when it accepts
public connections, so a client does not need to host it. When the server does not accept public connections, the client
builds and runs the local bridge as it does today.

Open: how a hosted MCP would authenticate each connection, and whether a hosted submit hands the source to the server's gate.
Neither is decided. The local bridge remains the fallback either way.

## Provenance

Every queued row carries `project`, `config_hash`, `job_key`, `lease_id`, a
contributor label, `key` and a score. Cross-project priors are dropped by
`metrics.FilterPriors`, and priors with an empty input hash are treated as
stale. A queued candidate is not a verified match; the authoritative gate still
runs on the trusted node before any PR is opened.

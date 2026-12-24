# Reddington architecture

```
decomp repo (public)
  └── .reddington/config.toml   ← compiler, ROM hashes, build, generators, server URL
             │ fetched over HTTPS, hashed into config_hash
             ▼
client (thin binary or full bundle)
  ├─ config resolution: CLI > REDDINGTON_* env > local setting > repo config > default
  ├─ asset cache: <user data dir>/reddington/assets/<project>/<config_hash>/<asset>
  ├─ ROM checked by hash; only its fingerprint is stored locally
  ├─ local status page on 127.0.0.1:7070, with "tidy up downloaded assets" (planned for removal)
  └─ verifies the signed manifest before installing anything
             │ signed manifest request: GET /manifest?project=&hash=
             ▼
worker (optional second binary)
  ├─ signed lease → permute candidates → hashed rows → signed result
  ├─ submission key resolved at runtime from --submission-key, the environment or a key file (the OS keychain with --use-keyring)
  └─ --process: authoritative gate → dry-run attributed PR (real PR requires opt-in)
             │
             ▼
Reddington server (trusted local stack) on 127.0.0.1:7071
  ├─ project registry, signed manifests, leases, idempotent result intake
  ├─ authoritative verifier (sealed assets resolved by hash → private path)
  ├─ PR bot with Co-authored-by and a runtime keyring token
  ├─ JSONL ledger → signed public metrics feed
  └─ Go vector ingest → Qdrant / Memgraph / Ollama (server-side only)
             ▲
       Cloudflare Tunnel (outbound only, no inbound ports)
```

`GET /projects` is the public directory. Optional Tier 1 clients (`reddington-mcp`)
read the directory, manifests and metrics, claim leases and write candidates to a
local outbox; they never verify, sign or open PRs.

## Invariants

- All state is namespaced `project_id / config_hash / job_key`.
- Work is distributed as recipes: generator, salt, shard index/count, base commit.
- Candidate files are content-addressed; results carry keys and outcomes, not file bodies.
- A cached verdict carries the hash of the inputs it summarises, and positive
  verdicts are never trusted.
- A client "match" claim is never final; the trusted node re-verifies before a PR.
- The public config contains only relative paths and hashes. Sealed assets are resolved
  server-side by hash to private paths.
- The ROM is always contributor-supplied; only its fingerprint is recorded.
- Platform differences live only in `internal/platform`.

## What is implemented

- `internal/config`, `internal/protocol`, `internal/assets`, `internal/server`,
  `internal/verify`, `internal/prbot`, `internal/attribution`, `internal/metrics`,
  `internal/ingest`, `internal/mcp` and `internal/rom` are implemented and tested.
- The config allowlist (`config.AllowedGenerators`) holds `permute` (`internal/adapters/bh`), the `solve:*` kinds and, for x86
  function projects, `flags`, `author` and `seeds`; unimplemented generator ideas are not advertised. See
  [Generators](GENERATORS.md).
- `reddington` does contributor setup and the status page. `reddington-worker`
  leases, generates with `permute`, submits signed rows and, with `--process`,
  runs the authoritative gate and publishes an attributed dry-run PR. Real PR
  creation is an explicit `--real-pr` opt-in using a token read at runtime from a file, a named variable or, when asked, the OS keyring.
- There is no Python sidecar; vector ingest is Go code on the server side.

See [How it works](how-it-works.md) for the plain-language version.

## Planned: the client and server split (not built)

Everything in this section is planned, not built. The diagram above is what the code does today. The maintainer's decisions of
2026-12-24 change the split like this:

```
decomp repo (public)                 volunteer's machine                    Reddington server
.reddington/config.toml  ──────────▶ one client binary (CLI or native  ───▶ leases, heartbeat, gate,
(server URL optional)                window): setup, work loop, worker      landing, operator web UI,
                                     code in-process, heartbeat             shared MCP (if public)
                                     │                                       ▲
                                     └─ pull request from the volunteer's fork ─▶ forge ─▶ server gates and merges
```

- The client and the worker become one binary, and `open-loop.sh` retires. The local status page on 7070 is removed.
- The forge credential stays on the volunteer's machine. The server gates the pull request, which carries the regenerated
  progress files (made by the client by default) and which the server confirms at gate time.
- The server also gets a web UI for the operator, a heartbeat that replaces `/renew`, and a gate that every author goes through.
- Compilers are native Anachron-R programs on the client, with the original compiler under Wine as the server's cross-check.

The detail is in [Client](client.md#planned-one-client-binary-not-built), [Server](server.md#planned-server-management-not-built),
[Config schema](config-schema.md#planned-three-groups-and-an-optional-server-url-not-built) and
[x86 projects](X86.md#planned-native-compilers-and-the-wine-cross-check-not-built).

## Wire types

Defined in `internal/protocol/contract.go`; config shape in `internal/config/contract.go`;
candidate/outcome shape in `internal/engine/contract.go`. The server returns a
`SignedEnvelope` whose signed payload carries the server public key as
`server_public_key`; the client pins the server URL fingerprint on first use and
recovers the key from that signed payload.

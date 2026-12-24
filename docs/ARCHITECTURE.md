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
  ├─ local status page on 127.0.0.1:7070, with "tidy up downloaded assets"
  └─ verifies the signed manifest before installing anything
             │ signed manifest request: GET /manifest?project=&hash=
             ▼
worker (optional second binary)
  ├─ signed lease → permute candidates → hashed rows → signed result
  ├─ submission key resolved at runtime from --submission-key or the OS keychain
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
- `permute` in `internal/adapters/bh` is the only implemented generator and the
  only name in the config allowlist; unimplemented generator ideas are not advertised.
- `reddington` does contributor setup and the status page. `reddington-worker`
  leases, generates with `permute`, submits signed rows and, with `--process`,
  runs the authoritative gate and publishes an attributed dry-run PR. Real PR
  creation is an explicit `--real-pr` opt-in using a token read at runtime from a file, a named variable or, when asked, the OS keyring.
- There is no Python sidecar; vector ingest is Go code on the server side.

See [How it works](how-it-works.md) for the plain-language version.

## Wire types

Defined in `internal/protocol/contract.go`; config shape in `internal/config/contract.go`;
candidate/outcome shape in `internal/engine/contract.go`. The server returns a
`SignedEnvelope` whose signed payload carries the server public key as
`server_public_key`; the client pins the server URL fingerprint on first use and
recovers the key from that signed payload.

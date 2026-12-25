# Reddington wire protocol

This document is the normative description of the signed wire contract in
`internal/protocol` and the deterministic work partition in `internal/shard`.
The Go types live in `internal/protocol/contract.go`; that file is owned by the
parent and only its three function bodies are implemented here.

Trust boundary: clients regenerate work from public recipes and return compact
(key, outcome) rows. A client "match" is a claim, never a verdict. The trusted
node re-verifies before anything is accepted or attributed. No ROM bytes,
private compiler paths, contributor tokens or file bodies travel over this
protocol.

## Canonical JSON - `CanonicalJSON(v any) ([]byte, error)`

All signing and hashing uses one canonical encoding:

1. Every object key is sorted by byte order - **including struct field names**,
   not just map keys. This is why the implementation re-decodes the first
   encoding into a generic value and re-encodes it: `encoding/json` emits
   struct fields in declaration order but sorts map keys.
2. No insignificant whitespace. One JSON value, no trailing newline in the
   returned bytes.
3. No HTML escaping of `<`, `>` or `&` (`SetEscapeHTML(false)`).
4. Numbers keep their textual form (`json.Number`); `1.0` and `1` are distinct.
5. Unsupported values are errors, never partial output: functions, channels,
   complex numbers, non-finite floats and cyclic values are rejected.

Golden fixture: `internal/protocol/testdata/canonical.golden` pins the encoded
`Manifest` shape. It is reviewed in PR, not auto-updated in CI.

## Signing - `SignEnvelope` / `VerifyEnvelope`

- `SignedEnvelope{Payload, Signature}` carries already-canonical JSON bytes
  plus an Ed25519 signature over exactly those bytes (64 bytes).
- `SignEnvelope` rejects a private key of any length other than 64 bytes and
  copies the payload; `ed25519.Sign` is deterministic for a key and payload.
- `VerifyEnvelope` first checks the public key is 32 bytes and the signature is
  exactly 64 bytes - a truncated or extended signature is an error, never a
  partial match. It returns a copy of the payload only when
  `ed25519.Verify(pub, payload, signature)` succeeds; otherwise it returns a
  descriptive error and no payload.
- Callers verify manifests and leases before using them and verify submissions
  before recording them. Replay/expiry/idempotency are enforced by the server
  control plane, not by the signature primitive.

## Wire types

| Type | Purpose | Key fields |
|---|---|---|
| `Manifest` | signed, public job description | `project_id`, `config_hash`, `hash_version`, `base_commit` (the coordinator's current base for the project), `functions_sha256`, `open_sha256`, `symbols_sha256` (digests of the lists at that base, computed by the coordinator; each omitted when the project has no such list), `generator_versions`, `shard_count`, `asset_manifest_url`, `server_public_key` |
| `Lease` | time-limited shard claim | `id`, `job_key`, `shard_index`, `shard_count`, `expires_at_unix` |
| `ResultRow` | compact outcome (no file bodies) | `name`, `key`, `outcome`, `score`, `shape`, `build_error`, `regression`, `cached`, `elapsed_ms`, `toolchain_hash` |
| `Result` | one idempotent submission | `lease_id`, `job_key`, `rows`, `contributor_id` |
| `LedgerEvent` | one authoritative JSONL line | `ts_unix`, `kind`, `project_id`, `config_hash`, `hash_version` (omitted on rows written before version 2, which means version 1), `job_key`, `contributor_id`, `detail` |
| `SignedEnvelope` | canonical bytes + Ed25519 signature | `payload`, `signature` |
| `BaseClaim` | what the project's landing signs with the verifier key after a merge, sent to `POST /base` | `project`, `hash`, `commit` (the 40-digit merge commit) |

The coordinator writes one more kind of ledger event, `base`, when a project's base commit moves. Its `detail` is
`<old commit> <new commit> <cause>`, with the cause `landing` (a signed `BaseClaim` was accepted) or `config` (the operator set
a newer `base_commit` in the server's config file). The event has no field of its own, so every row written before it stays
byte-identical. See [Server](server.md#the-base-commit-and-the-lists).

`Result` submissions are keyed by `(job_key, row.key)`; every row's key comes
from `CandidateKey` below, so re-submitting the same result is idempotent.

## Sharding - `internal/shard`

- `ShardIndexes(n, index, total)` returns positions `pos` in `[0,n)` with
  `pos%total == index`, ascending. It errors when `total <= 0`, when `index`
  is outside `[0,total)`, or when `n < 0`. Property tests prove that for every
  total from 1 to 16 the shards are complete (cover all positions) and
  disjoint (no position appears twice).
- `JobKey(projectID, configHash, generator, salt, shardIndex)` is lowercase
  hex SHA-256 of length-prefixed fields in this order:
  `"v1"`, `projectID`, `configHash`, `generator`, `salt`, `shardIndex`.
  Every string is prefixed with an 8-byte big-endian byte length; the integer
  is encoded directly as 8 bytes big-endian. Length prefixes make field
  boundaries unambiguous ("ab"+"c" cannot collide with "a"+"bc").
- `CandidateKey(salt, funcName, base, candidate)` is lowercase hex SHA-256 of
  `write("v1"), write(salt), write(funcName), set("base", base),
  set("candidate", candidate)`, where `write` is the length-prefixed field
  above and `set(tag, files)` emits `write(tag)`, an 8-byte big-endian file
  count, then for each path sorted by byte order, `write(path)` and
  `write(contents)`. This mirrors the reference driver's semantics: the key
  commits to both the base tree and the candidate delta, in that order, with
  sorted paths and length-prefixed bodies. Golden fixture:
  `internal/shard/testdata/candidate_key.golden`.
- Bumping any hash layout requires bumping the version tag from `v1` so old
  keys cannot be silently reinterpreted.

## Rows and merge - `WriteRows`, `ReadRows`, `MergeRows`

- `WriteRows` emits one canonical JSON `ResultRow` per line with a trailing
  newline; a nil/empty slice writes nothing. Writer errors and short writes
  are returned.
- `ReadRows` parses JSONL and accepts any key order or insignificant
  whitespace (so rows produced by plain `encoding/json` are readable). It
  fails closed on blank lines, malformed JSON, non-object rows (`null`,
  arrays, scalars), duplicate object keys, unknown fields, extra values on a
  line, lines over 16 MiB and reader errors: all produce an error and **no**
  partial rows. A missing final newline is accepted.
- `MergeRows(shards)` fails closed: zero shards, a nil or empty shard, or a
  key appearing in more than one row (within or across shards) are errors
  with no result. On success it returns a fresh slice sorted ascending by
  `row.Key`; input shards are not aliased or modified.
- There is a fuzz target `FuzzReadRows` that asserts the no-partial-results
  invariant on hostile input.

## Ledger - `internal/protocol/ledger.go`

`OpenLedger(path)` opens or creates an append-only JSONL event log. Every line
is a canonical `LedgerEvent` followed by `\n`.

- `Append` rewrites the whole log through `platform.WriteFileAtomic`, so a
  crash or failed write cannot leave a half-written line. The in-memory log is
  only advanced after the atomic write succeeds. A mutex serialises appends
  within one process; callers needing multiple processes must add external
  locking (not part of this leg).
- `OpenLedger` validates every existing line eagerly. A malformed line, blank
  line, unknown field, duplicate key, extra value, non-canonical encoding or
  missing trailing newline is a hard error - the log is never silently
  repaired.
- `ReadAll` returns a defensive copy in append order. Files are created with
  mode `0600`. Contributor IDs are allowed; tokens and PATs are never written
  to the ledger.

## Verification commands

From the worktree, with the pinned toolchain on `PATH`:

```
go test ./...
go test -race ./...
go test ./internal/shard -run '^$' -fuzz=FuzzReadRows -fuzztime=5s
```

Golden fixtures are pinned by tests and reviewed in PR, never regenerated in
CI. `docs/ARCHITECTURE.md` remains parent-owned.

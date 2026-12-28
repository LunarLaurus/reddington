# Reddington server control plane

The server is the trusted coordinator. It runs on the operator's own machine,
binds to loopback by default, and is reached however you choose to expose it: a
direct bind, a reverse proxy or an outbound-only tunnel (docs/DEPLOYMENT.md). It registers projects, publishes signed manifests, leases
deterministic shards, accepts idempotent result rows, keeps a JSONL ledger and
serves a signed public metrics feed.

Default bind address: `127.0.0.1:7071`. The server refuses to start if the
configured port falls in a reserved range, `8000-8999` by default; the ranges are
the `reserved_ports` setting (`none` allows every port). Every setting here is
also a flag and an environment variable: see docs/settings.md.

Packages owned by this leg: `internal/server/**`, `cmd/reddington-server/**`.
Wire data types come from `internal/protocol/contract.go`; signing and canonical
JSON are implemented locally in `internal/server` so this leg never calls the
other legs' panic stubs. The parent can swap in a shared `Signer` later.

## Running

`reddington-server help` and `reddington-server help <command>` print the flags without starting anything
(see [Command line](CLI.md)).

```sh
reddington-server --config /path/to/server.json
```

`--config` is optional; without it the server uses
`<user config dir>/reddington/server.json` and writes a default config there if
the file does not exist. `SIGINT`/`SIGTERM` trigger a graceful shutdown.

## Config file shape

```json
{
  "listen_address": "127.0.0.1:7071",
  "signing_key_path": "<data dir>/reddington/state/signing.key",
  "state_dir": "<data dir>/reddington/state",
  "lease_ttl_seconds": 300,
  "projects": [
    {
      "project_id": "some-decomp",
      "config_hash": "<64 hex chars: the config_hash that reddington-config-check prints>",
      "hash_version": 2,
      "repo": "https://github.com/example/some-decomp",
      "base_commit": "<40 hex chars: the commit the project starts from>",
      "public_key": "<base64 32-byte Ed25519 public key>"
    }
  ]
}
```

Rules:

- `listen_address` must be `host:port` with a port outside the reserved ranges
  (`reserved_ports`, default `8000-8999`). Loopback is the default and the
  recommended bind behind a tunnel or a reverse proxy.
- Optional keys, each with a flag and a variable (docs/settings.md): `reserved_ports`,
  `connect_ttl_seconds`, `max_pending_per_ip`, `max_pending_total`, `signature_window_seconds`
  and `allow_http`. A zero or empty value takes the built-in default, and a default is never
  written back to the file.
- `state_dir` holds `ledger.jsonl`, the default signing key, `bases.json` and the clones in `repos/` (see
  [The base commit and the lists](#the-base-commit-and-the-lists)). An empty value
  resolves through `platform.StateDir("reddington")`.
- `projects[].config_hash` is a SHA-256 hex digest; `base_commit` is the full 40-digit git
  SHA the project starts from (the server binary refuses an abbreviated one); `project_id` is URL-safe (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`) and is the config's `[project] id`.
- `projects[].hash_version` is the version of `config_hash` and must be `2` (see the config schema, "Canonical bytes, config
  hash and project id"). An entry without it, or with another number, is refused with a message to register the project
  again. A `config_path` that names another `[project] id` than the entry's `project_id` is refused too.
- `projects[].public_key` is the Ed25519 key that authorises **result
  submissions** for that project. Each project may use a different key, which
  is what keeps submissions isolated between projects.
- `projects[].verifier_public_key` (optional, base64 Ed25519) is the key of the project's trusted verifier. Only a claim
  signed with it can close a function (`POST /verified`); a project without it can never show a function as confirmed.
- `projects[].config_path` (optional) is the project's `.reddington/config.toml` on this machine: the host copy of the
  config. With it the command serves the project's agent kit. The file must pass the config check, hash to `config_hash` and
  name the project's `[project] id`, or the project is not registered and the start stops. The lists the config names are not
  read from its folder: the server reads them from its own clone, at the project's base commit (see
  [The base commit and the lists](#the-base-commit-and-the-lists)). Without `config_path` the project has no kit, no lists
  and declares no pull request labels. The server also reads `[landing] pr_labels` from this file and serves them in the signed
  manifest, which is where `reddington-landing` learns the labels of its pull requests (see [Landing](LANDING.md#labels)).
  A server built without the clone (the library default, used by tests) still reads the lists from the folder of
  `config_path`, checks them as the project's CI does (`reddington-config-check project`, see
  [Committed project files](config-schema.md#committed-project-files)) and serves their digests in the manifest.
- `SaveConfig` writes atomically with owner-only permissions. Config files never
  contain private keys, contributor PATs or tokens.

## Signing key handling

The server owns one Ed25519 signing key. It signs manifests, leases and
metrics. The *public* half is published inside every signed manifest payload as
`server_public_key`; clients verify the signature with that key and pin the
server URL fingerprint per `(project, server_url)`. When a project's
`.reddington/config.toml` declares `[server].public_key`, clients also require
that key to equal the declared pin.

- If `signing_key_path` does not exist, the server generates an Ed25519 keypair
  and writes the base64-encoded 32-byte **seed** to that path via
  `platform.WriteFileAtomic` with `0600` permissions.
- On subsequent starts the seed is read back and the same keypair is restored.
- Tests inject an in-memory signer (`GenerateSigner` / `WithSigner`) and use
  `t.TempDir()`, so they never read or write real credentials.
- The client pins the server *URL* in local state, and additionally enforces the
  signing key when the project config declares `[server].public_key`. Treat key
  rotation as an explicit operator action: update the config's pin deliberately,
  because clients with the old pin will refuse a manifest signed by a new key.
  Changing the URL still requires clients to re-approve.

Canonical JSON for all signing is compact JSON with recursively sorted object
keys and exact integer literals (`canonicalJSON`). Signatures are Ed25519 over
those canonical bytes.

## HTTP endpoints

All error bodies are `{"error":"<code>"}` unless noted. Wrong methods are
rejected by the router.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | `{"status":"ok"}` |
| GET | `/projects` | Sorted public directory: `project_id`, `config_hash`, `hash_version`, `repo`, `base_commit` (the current base, from the coordinator's state) |
| GET | `/manifest?project=&hash=` | Signed manifest for a registered generation; its `base_commit` is the current base, and `functions_sha256`, `open_sha256` and `symbols_sha256` are the digests of the lists at it |
| POST | `/lease` | Claim a deterministic shard, returns a signed lease |
| POST | `/renew` | Extend a live lease |
| POST | `/result` | Idempotent result intake (a match row of a function lease also writes a `match` ledger event: `<function> <row key>`) |
| GET | `/ledger?project=&hash=` | JSONL events (optional filters) |
| GET | `/agents.md?project=` | The agent kit page of a project that named its config (ETag is the version) |
| GET | `/kit/version?project=` | `{"version": ...}`, cheap to poll; the version changes when the work done does |
| GET | `/bands?project=` | A function project's open work in bands (by size, or by gap for open functions), largest first. Confirmed functions of an open project are not listed; claims show as claimed and lapse (72 h for a claim, the lease TTL for a lease) |
| GET | `/packet?project=&function=` | The briefing for one function (address, size, switches, source path, gate command shape, rules, `untrusted_hints`: other contributors' giveup reasons, cleaned to one plain line without backticks or angle brackets); never bytes |
| POST | `/giveup` | Hand a leased function back: `project`, `hash`, `function`, `lease_id`, `reason` (at most 200 characters, one line), optional `closest_source_sha256`; recorded as a `giveup` ledger event |
| POST | `/verified` | The trusted verifier confirms a claimed match: `{"claim": {project, hash, function, row_key, optional size}, "signature"}` signed with the verifier key; needs an earlier `match` event for that row; recorded once as a `verified` ledger event (the optional `size`, 1 to 1048576, is the declared size of an open function and is added to the event detail; the page counts it as verified bytes when it lies within the function's gap) |
| POST | `/refused` | The trusted verifier records that a function was left out of a landing because it broke the project's checks: `{"claim": {project, hash, function, reason}, "signature"}` signed with the verifier key; needs no earlier `match` event; `reason` is one public line of at most 200 characters; recorded once as a `refused` ledger event, detail `<function> <reason>` |
| POST | `/base` | The project's landing reports the merge commit of a landing: `{"claim": {project, hash, commit}, "signature"}` signed with the verifier key; the coordinator checks the commit and moves the project's base to it (see [The base commit and the lists](#the-base-commit-and-the-lists)); recorded as a `base` ledger event, detail `<old commit> <new commit> landing` |
| POST | `/connect` | An agent asks for a contributor identity: `project`, `public_key` (base64 Ed25519), `label` (printable ASCII, at most 64 characters). Returns an 8-character `code`, a `poll_token` (shown once) and `expires_in` (600). Held in memory only, at most 5 waiting per source address |
| POST | `/connect/poll` | `{"poll_token"}`: 202 waiting, 403 denied, 410 expired or already collected, 200 `{contributor_id, project, fingerprint}` once, 404 unknown |
| GET | `/metrics?project=&hash=` | Signed public aggregates |

### GET /manifest

Requires both query parameters. A missing parameter is `400
missing_parameters`, a malformed hash is `400 bad_hash`, and an unknown pair is
`404 unregistered_project`. Only registered projects get manifests.

Response is a `SignedEnvelope`:

```json
{
  "payload": "<base64 canonical JSON of protocol.Manifest>",
  "signature": "<base64 Ed25519 signature>"
}
```

Verify the signature over the decoded payload with the server public key before
trusting the manifest.

### POST /lease

```json
{
  "project": "some-decomp",
  "hash": "<64 hex>",
  "generator": "permute",
  "contributor_id": "alice",
  "shard_count": 512
}
```

`shard_count` defaults to 512 when omitted. Shard assignment is deterministic
per `(project, hash, generator)`: a monotonic counter selects `index =
counter % shard_count`, and the job key is a SHA-256 of the recipe. Errors:
`400 bad_hash`, `400 bad_generator`, `404 unregistered_project`.

Response `200` is a `SignedLease`:

```json
{
  "lease": { "id": "...", "job_key": "...", "project_id": "...", "config_hash": "...",
             "generator": "...", "shard_index": 0, "shard_count": 512,
             "expires_at_unix": 1730000000 },
  "signature": "<base64 signature over canonical lease JSON>"
}
```

### POST /renew

Body is a `SignedLease` (`{"lease": ..., "signature": ...}`). The signature must
verify; a tampered lease is `401 bad_signature`. An unknown id is `404
unknown_lease`, a changed lease is `400 mismatched_lease`, and a lease past its
expiry is `410 expired_lease`. On success the expiry is extended and a freshly
signed lease is returned.

### POST /result

```json
{
  "lease": { ...the lease you were issued... },
  "lease_signature": "<base64 signature received with the lease>",
  "result": {
    "lease_id": "...", "project_id": "...", "config_hash": "...", "job_key": "...",
    "contributor_id": "alice",
    "rows": [ { "name": "...", "key": "...", "outcome": "...", "score": 42 } ]
  },
  "signature": "<base64 signature over canonical result JSON>"
}
```

Both signatures are checked: the lease signature with the **server** key and the
result signature with the project's registered **public key**. Fail-closed
rejections:

- `401 bad_signature` - either signature invalid, including a modified lease.
- `404 unregistered_project` / `404 unknown_lease`.
- `400 mismatched_lease` - lease id, job key, project or hash do not line up.
- `410 expired_lease` - the lease TTL has passed.
- `409` with `{"accepted":0,"duplicate":true}` (no `error` field) - a row key was
  already accepted for `(job_key, row.key)`, or appears twice in this batch.

Validation of the *entire* batch happens before any state is written: a
rejected submission never partially merges rows. Success is
`200 {"accepted":<n>}`.

### GET /ledger

Returns newline-delimited `protocol.LedgerEvent` JSON objects. With no filters
it returns all events; `project` and `hash` restrict the view. This is how
two-project isolation is observed: an event for project A never appears in a
project B query. Events record `register`, `lease`, `renew` and `result`
activity, and `base` when a project's base commit moves. The authoritative copy is
`<state_dir>/ledger.jsonl`, rewritten atomically on every mutation and reloaded
at startup.

### GET /metrics

Returns a signed `SignedEnvelope` whose payload is:

```json
{
  "projects": [ { "project_id": "...", "config_hash": "...", "jobs_leased": 12,
                  "rows_accepted": 34, "matches": 2, "build_errors": 1 } ],
  "total_rows": 34,
  "generated_at_unix": 1730000000
}
```

Only counts and public identifiers are exposed: no private paths, no state or
signing-key locations, no contributor identities and no tokens. `project` and
`hash` filters scope the feed to one generation.

## The base commit and the lists

The base commit of a project is state of the coordinator, not a line of its config. It is the commit that the manifest and
`GET /projects` serve and whose lists the coordinator works from. The server binary keeps, for every registered project, its
own clone of the project's repository, and reads the lists from the clone. The library default (`server.New` without
`server.WithGit`) keeps no clone: it serves the registered `base_commit` and reads the lists from the folder of `config_path`.

**State.** `<state_dir>/bases.json` holds the current base of each registration (`project_id`, `config_hash`,
`base_commit`), written atomically as the ledger is. `<state_dir>/repos/<project_id>-<12 hex of the config hash>/` is a bare
repository. The coordinator fetches it from the registration's `repo` URL with no credential (the projects are public) and
never writes to the project. Git runs through an argument list, never a shell, with no prompt, no user configuration and only
the https transport (http as well when the server runs with `allow_http`; a plain http `repo` URL is refused otherwise, and so
is a redirect from https to http); every commit id (40 hex digits) and path is validated first. The server image installs `git`
for this, and the state volume must hold the clones.

**At start.** The coordinator takes `base_commit` of the config file as the initial base, then compares it with the persisted
base, if there is one. It fetches only when a commit it needs is not in the clone yet.

| Case | Result |
|---|---|
| no persisted base | the config's `base_commit` is the base and is persisted |
| the config's commit is an ancestor of the persisted base (a stale config file) | the persisted base wins |
| the persisted base is an ancestor of the config's commit (the operator moved it forward) | the config's commit wins, is persisted and is written to the ledger as a `base` event with the cause `config` |
| neither is an ancestor of the other | the start stops with a message; remove `bases.json` after choosing the commit to start from |

A commit the repository does not hold, or one that is not a full 40-digit id, stops the start too.

**The lists.** The coordinator reads `.reddington/<list>` with `git cat-file blob <base>:.reddington/<list>`: the function list, the
open list and the symbol map that the config (the host copy at `config_path`) names. A list the config names that is missing at
the commit, or a function list that does not parse (the symbol map must be present; it is not parsed), stops the start and
refuses a move of the base. The config pins no list: the coordinator computes the SHA-256 of each list it read and serves the
digests in the signed manifest, as `functions_sha256`, `open_sha256` and `symbols_sha256` beside `base_commit` (a field is left
out when the project names no such list). A landing therefore moves the base without touching the config, and the manifest then
serves the new digests. The host copy of the config stays what it was: the coordinator reads the labels, the kit and the
identity from it. A server without the clone serves the digests of the lists in the folder of `config_path`, read at start.

**The clients.** Every client takes the base and the digests from the manifest, after it has verified the manifest's signature,
and never from its own config. The worker (`reddington-worker`) checks every list it reads (`--functions`, the matched list of an
open run, `--symbols`) against the served digest and passes that digest to the gate command (`{functions_sha256}`,
`{symbols_sha256}`); the trusted verifier of `--process` checks the lists against the same manifest, the one the run verified.
The agent bridge (`reddington-mcp`) fetches the manifest for every submission and verifies it with its pinned key. The worker
container runs `reddington-worker manifest` before every cycle, moves its checkout to the served base and checks the lists there
(see [The worker container](DEPLOYMENT-X86.md)). A list whose SHA-256 is not the served one is refused with an error that names
the file, both digests and the base, and so is a list the coordinator serves no digest for. The worker and `reddington-worker
manifest` verify the manifest with the key it carries, and when the project's config declares `[server] public_key` they
require that key and refuse a manifest signed with any other. `reddington-x86gate` and its offline subcommands (`census`,
`seeds`, `similar`, `twins`, `regress` and the others) contact no coordinator and read no config pin: a digest reaches them only
as an explicit flag (`--functions-sha256`, `--symbols-sha256`), which the gate command of a run is given from the manifest.

**Moving the base: POST /base.** When a landing merges, `reddington-landing` reports the merge commit. The body is
`{"claim": {"project", "hash", "commit"}, "signature"}`; the signature is Ed25519 over the canonical JSON of the claim (the
same form as the other claims), made with the project's verifier key, the key `POST /refused` uses. The claim has no time. A
copy sent later is harmless, since the commit is then the base or an older commit, which is refused. The coordinator, with the
signature checked first, does this, under a lock of its own per project:

1. A commit that is the base already answers `200 {"recorded":false,"base":"<commit>"}` and changes nothing.
2. It fetches the clone, and asks the remote for its default branch (never taken from the request).
3. It requires that the commit exists, is reachable from `origin/<default branch>`, and descends from the current base
   (`git merge-base --is-ancestor`; exit status 1 is a "no", any other failure is an error and not a "no").
4. It reads the lists at the commit, which must be present and parse, and computes their digests.
5. Only then does it write `bases.json`, append the `base` event to the ledger, switch to the new base and hand the new lists
   to the kit. A failed write puts everything back.

Any refusal changes nothing and returns `{"error":"<code>"}` (`lists_invalid` also carries a one-line `reason`): `400
missing_parameters`, `bad_hash`, `bad_commit`; `404 unregistered_project`; `403 no_verifier`; `401 bad_signature`; `501
base_unmanaged` (the server runs without the clone); `422 unknown_commit`, `422 lists_invalid`; `409 not_on_default_branch`,
`409 not_a_descendant`; `502 git_unavailable`; `500 persist_error`, `500 reload_error`. The base moves forward only. A report
that failed may be repeated, and a later landing's merge commit, a descendant of the one that was missed, moves the base the
same way. The landing's report needs a merge commit: see [Requirement: merge commits](LANDING.md#requirement-merge-commits).
The heartbeat is not built, so the base is served in the manifest and `GET /projects` and not in a heartbeat reply.

## Contributor identities

An operator approves connection requests on the server's own host. While running, the server also listens on a loopback port
the system picks and writes its address and a fresh token to `admin.json` in the state directory (mode 0600). The public port
never serves `/admin/...` (it answers 404), and the admin listener refuses any peer that is not loopback, any request with a
proxy header, and any request without the token. The commands read `admin.json`, so they work only for a process that can read
the state directory:

- `reddington-server connections` lists waiting requests (code, project, label, key fingerprint).
- `reddington-server approve CODE` shows the project, label and fingerprint and approves only after you type `yes`. There is no
  switch to skip the question.
- `reddington-server deny CODE`, `reddington-server contributors`, `reddington-server revoke ID`.

Approved contributors are stored in `contributors.json` (written atomically, mode 0600) with their public keys only. The
ledger records `connect` and `revoke` events with the contributor id and the key fingerprint, never a key or label. A project
that sets `"require_contributor_keys": true` demands, on `/lease` and `/giveup`, `contributor_id`, `signed_at_unix` (within
five minutes of the server clock) and `signature` (Ed25519 over the canonical JSON of the request with `signature` empty), and
on `/result` a signature by the contributor's key over the result instead of the project key. A revoked contributor is
refused with 403. A result or giveup must come from the contributor the lease was issued to (403 `lease_not_yours` otherwise). The id is the project slug plus 16 hex digits of the key hash, and a different key for a held id is refused, never rebound. The default is off, and then nothing about the existing requests changes.

**Who can use the flag.** `require_contributor_keys` works for both clients. The `reddington-mcp` bridge connects with
`reddington-mcp connect` and signs `claim`, `submit` and `giveup`. `reddington-worker` connects with
`reddington-worker connect --server URL --project ID --label NAME`, which keeps the key and the server-assigned id in a key
file (`--contributor-key-file` or `REDDINGTON_CONTRIBUTOR_KEY_FILE`, mode 0600, never inside the checkout; a default file when
none is named) or, with `--use-keyring`, in the OS keyring; the operator approves it once with `reddington-server approve`. A run then signs its lease request and its
result with that key and records the server's id, not the `--contributor` name. A worker with no approved identity stops before
its first `/lease` request and says how to get one; a revoked identity gets 403, and `connect` for a revoked key is refused
at once. A project without the flag is worked with the submission key as before.

**Behind a tunnel.** The per-source cap (5 waiting requests) counts the address the connection came from. When the
coordinator sits behind a tunnel in another container, the peer is not loopback, so the tunnel's header is not trusted and all
clients share the tunnel's address and one cap. When the tunnel runs on the same host and connects over loopback, its
`CF-Connecting-IP` header names the real source.

## Planned: server management (not built)

Everything in this section is planned, not built. It records the maintainer's decisions of 2026-12-24 on how the server
manages a project. The endpoints and behaviour above are what the code does today.

**Web UI.** The server gets a web UI that shows the leases, who is working on what, and the progress. It is for the operator
only.

**Heartbeat.** A client sends one about every 60 s. It renews the leases the client holds and replaces `/renew`, within the
size-based cap below. Five missed beats (about 5 minutes) free a lease; one missed beat does not. The payload carries ids and
progress only: a random per-install client id, the contributor key id, the project id, the lease ids, the function addresses,
the progress (candidates tried and best score), the client version and the OS and architecture. The server stores no label,
host name, IP address or path. The reply carries the current `base_commit`, so a client can finish its function, fetch the
new commit and carry on.

**Leases.**
- Leases persist across a restart, and a new generation loads without one (hot reload).
- One time curve covers both: t = 337.5 s x 2^(summed gap / 128), where the gap is summed over every function a lease or claim
  covers. A worker lease is capped at 1 h (reached at about 437 bytes). A claim has a floor of 1 h and a cap of 24 h (reached
  at 1024 bytes). The caps limit the total hold, renewals included.
- A result from an older generation is accepted when the function is still open, its gap is the same and its headers are
  unchanged. Otherwise the client may update to the current base and run it again.

**Gating a pull request.** Fleet work and outside pull requests take one route:
- The verifier compiles the source of the pull request or claim in the capped, no-network container.
- The server posts a required status check, `reddington/gate`, on every pull request.
- Any author is gated and rate-limited by standing: 5 functions a day to start, 5 more for each KB verified, up to 100.
  Standing and limits count per forge login by default, across that person's keys and machines, and a project may set its
  own limits in its config. The operator can block an author.
- The pull request is refused as junk when the source does not compile, uses forbidden forms (inline assembly, byte arrays,
  fixed addresses, casts only to force bytes), has no valid header, touches files other than its sources, `include/` and the two regenerated files named below, or
  has a score that does not improve.
- A change to `include/` re-gates every matched function that uses it, and a lost MATCH refuses the pull request. `tools/`,
  `.github/`, `.reddington/` and `tables/` are never editable by a contributor, with one exception: a pull request may
  change `.reddington/functions.toml` and `STATUS.md`, the two regenerated files (see Landing), and the server confirms them
  at gate time. Any other change under `.reddington/` is refused.
- The score is the gate's DISTANCE tuple, ranked in this order: order, size, slots, regs_local, regs_eval, bytes. A function
  that is not SAME lands when its score is strictly better than main's. With no source on main, it lands when at least 10% of
  its own compiled bytes are right and its size is within the gap. On an equal score it lands only if the gate proves more:
  fewer masked bytes, then more resolved references. A change that only differs in taste gets a label and waits for the
  maintainer. Header states are OPEN and MATCH only, and a MATCH header that is not SAME blocks the pull request.
- A failing pull request gets a comment with the first differences and a label, and is gated again on every push.

**Landing.**
- The server merges with a merge commit.
- Fleet batches are one pull request per project per run, at most 25 functions, from a branch in the repository. A
  volunteer's pull request comes from a fork, one per client run, at most 25 gated matches.
- One rule for every pull request: it carries the regenerated `.reddington/functions.toml` and `STATUS.md`. By default the
  client makes them in Go. For major contributors (high standing) the server may supply them instead; that is tentative. The
  server confirms them at gate time, which saves a run after the merge. When another merge leaves a pull request's files
  stale they are refreshed, by the client or prompted by the heartbeat reply. The required `check` of each decomp repo stays
  strict.
- A red bot pull request is bisected and retried, and the function that breaks it is recorded as refused in the ledger.
- Built for fleet batches: `reddington-landing` does the four lines above (one pull request per project per run, at most 25
  functions, the regenerated files on the branch, merge when green, bisect and refuse). See [Landing](LANDING.md). The
  verifier, outside contributors' pull requests and the hot registration of a new generation are not built.
- Trailing bytes: a SAME function lands as MATCH at its own size and its tail is never counted by that landing. A tail that
  the server proves is linker fill up to the next start is recorded as padding, in its own class. Any other tail gets its own
  start and open entry. (Today `open_short` counts such a MATCH as OPEN and `openlist.Build` drops the tail.)

**Standing.** Verified bytes and verified functions are recorded apart. Improvements that do not match count a little,
weighted below matches. Lease tiers come later.

**Access and data.**
- The server polls GitHub for pull requests and CI results, because GitHub cannot reach the coordinator.
- Public credit is by GitHub login: outside contributors under their own, fleet work under the project's public handle.
- Checks that need the program run on the server only; there are no GitHub assets repositories.
- The server re-runs a pinned headless Ghidra when a target or the export script changes, and commits differing tables as
  data.

**Contributor keys.** A public key is approved automatically, rate-limited per forge login as above, and the operator can block it. Today the
operator approves each key with `reddington-server approve`.

**Compiler reference.** The server prefers the Anachron-R `-r` programs and cross-checks with the original compiler under
Wine. See [x86 projects](X86.md#planned-native-compilers-and-the-wine-cross-check-not-built).

## Cloudflare Tunnel notes

Only state in `internal/server` is local; the public endpoint is the tunnel.
Recommended pattern:

1. Run `cloudflared tunnel create reddington` and keep the tunnel credentials
   outside the repo.
2. Point the tunnel at `http://127.0.0.1:7071` in the tunnel config:

   ```yaml
   tunnel: <uuid>
   credentials-file: /path/to/<uuid>.json
   ingress:
     - hostname: reddington.example.com
       service: http://127.0.0.1:7071
     - service: http_status:404
   ```

3. Publish a DNS route to the tunnel. No inbound firewall rule is needed: the
   tunnel is outbound-only.
4. Keep the server on loopback. If the tunnel is down, the LAN bind still works;
   clients should report the failure rather than retry against a different
   host.
5. Configure each project's `[server] url` in its `.reddington/config.toml` to
   the tunnel hostname, and declare the server's Ed25519 public key as
   `[server].public_key` so clients reject a rotated signing key. Never put the
   tunnel token, credentials file path or any private asset path in the config,
   ledger or metrics.

## Tests

```sh
go test -race ./...
```

Coverage lives in `internal/server/*_test.go`: httptest integration for every
endpoint, concurrent claim/submit under `-race`, idempotent resubmission,
duplicate-batch rollback, two-project isolation, tampered signature and lease
rejection, expired leases, registry validation and conflicts, JSONL persistence
across restart, config/key handling and the no-8000-range default.

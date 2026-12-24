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
      "config_hash": "<64 hex chars: sha256 of canonical .reddington/config.toml>",
      "repo": "https://github.com/example/some-decomp",
      "base_commit": "<40 or 64 hex chars>",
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
- `state_dir` holds `ledger.jsonl` and the default signing key. An empty value
  resolves through `platform.StateDir("reddington")`.
- `projects[].config_hash` is a SHA-256 hex digest; `base_commit` is a hex git
  SHA; `project_id` is URL-safe (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`).
- `projects[].public_key` is the Ed25519 key that authorises **result
  submissions** for that project. Each project may use a different key, which
  is what keeps submissions isolated between projects.
- `projects[].verifier_public_key` (optional, base64 Ed25519) is the key of the project's trusted verifier. Only a claim
  signed with it can close a function (`POST /verified`); a project without it can never show a function as confirmed.
- `projects[].config_path` (optional) is the project's `.reddington/config.toml` on this machine. With it the command serves
  the project's agent kit. The file must hash to `config_hash`, and a function list it names is read from the same folder and
  checked against its pin; anything else stops the start. Without it the project has no kit.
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
| GET | `/projects` | Sorted public directory: `project_id`, `config_hash`, `repo`, `base_commit` |
| GET | `/manifest?project=&hash=` | Signed manifest for a registered generation |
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
activity. The authoritative copy is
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
file (`--contributor-key-file` or `REDDINGTON_CONTRIBUTOR_KEY_FILE`, mode 0600, never inside the checkout) or, without one, in
the OS keyring; the operator approves it once with `reddington-server approve`. A run then signs its lease request and its
result with that key and records the server's id, not the `--contributor` name. A worker with no approved identity stops before
its first `/lease` request and says how to get one; a revoked identity gets 403, and `connect` for a revoked key is refused
at once. A project without the flag is worked with the submission key as before.

**Behind a tunnel.** The per-source cap (5 waiting requests) counts the address the connection came from. When the
coordinator sits behind a tunnel in another container, the peer is not loopback, so the tunnel's header is not trusted and all
clients share the tunnel's address and one cap. When the tunnel runs on the same host and connects over loopback, its
`CF-Connecting-IP` header names the real source.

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

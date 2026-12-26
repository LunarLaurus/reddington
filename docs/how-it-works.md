# How Reddington works (plain English)

This is the friendly tour. For exact schemas and wire formats, follow the links
at the bottom. Nothing here requires an AI agent, a cloud account or a host
Python installation.

## The short version

A decomp project publishes a **recipe**: which compiler to use, which hashes of
the target (a ROM or an executable) are acceptable, how to build, how to check the build, and where the coordinator
lives. A contributor runs a small program that fetches the recipe's tools and
checks them byte-for-byte. The coordinator hands out small slices of work and
stores only tiny result rows. Before any pull request is opened, the trusted
node rebuilds the work in a clean scratch tree and checks it for real.

There are three roles:

| Role | What they do | What they never do |
|---|---|---|
| **Decomp author** | Adds `.reddington/config.toml` to their repo and registers the project on the server | Bundle the target, embed a secret, hardcode a server hostname in client code |
| **Contributor** | Runs the client, supplies their own copy of the target, lends CPU and memory | Send the target's bytes, hold a PAT, decide what counts as a match |
| **Trusted server** | Publishes signed manifests, leases jobs, accepts rows, rebuilds and attributes | Trust a cached "match", store targets, expose private paths or identities in metrics |

## A walkthrough, step by step

### 1. The project writes one config file

The decomp repo adds `.reddington/config.toml`. It is deliberately boring. This
one is for an N64 ROM built with IDO 5.3; an executable project has a `[target]`
table instead of `[rom]` and checks one function at a time (see [x86 projects](X86.md)):

```toml
[project]
id = "some-decomp"
repo = "https://github.com/example/some-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "baserom.us.z64"
sha256 = ["<known-good hash>", "<alternate regional hash>"]

[server]
url = "https://coordinator.example"
public_key = "<base64 Ed25519 public key, optional>"

[toolchain]
mode = "local"
compiler_dir = "tools/ido5.3_recomp"
compiler_dir_sha256 = "<hash of the whole directory>"
extra_assets = ["mips-linux-gnu", "splat"]

[assets]
manifest = ".reddington/assets.json"

[build]
command = "make -j{n} VERSION=us QUIET=1"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 512
salt = "<hex salt>"
```

The config contains only **relative paths and hashes**. It cannot point at a
private file or leak a credential. `reddington-config-check` prints the
`project_id` (the config's `[project] id`), the `config_hash` and its `hash_version`; the hash covers the fields that
decide what a result means (the target, the compiler, the build commands and the sharding), so changing one of them starts
a fresh namespace instead of mixing incompatible results. Fields such as the server URL, the base commit and the labels
are not hashed.

### 2. The client resolves where to connect

Settings are read in this order:

```
command-line flag > REDDINGTON_* environment variable > local settings > repo config > built-in default
```

So a contributor can override the project's suggested server with `--server` or
`REDDINGTON_SERVER`. All state is namespaced by `project_id / config_hash / job_key`,
which is what keeps two projects from contaminating each other.

### 3. First use pins the server

A repo could nominate any server, so on first use the client stops and asks you
to approve the server's fingerprint. The fingerprint is a SHA-256 of the
normalised server URL (credentials in the URL are ignored):

```
reddington: server https://coordinator.example is not trusted: fingerprint a1b2...;
re-run with --trust-server-fingerprint=a1b2... to approve it
```

You copy it into the command once. It is saved in local state and later runs are
quiet. Changing the URL requires a new approval.

### 4. Assets are fetched and checked

The client asks the server for a signed manifest using the real endpoint shape:

```
GET /manifest?project=<project_id>&hash=<config_hash>
```

The response is a signed envelope. The client verifies the Ed25519 signature
using the public key **inside the signed payload**, then checks that the manifest's
project id and config hash match what it asked for. Only then does it read the
asset catalogue and download each asset.

Every asset is downloaded to a temporary file, checked for exact size and SHA-256,
then atomically published into its namespace. A failed or truncated download never
overwrites a verified copy. On later runs, assets that still match their pins are
reused without network access.

### 5. Your copy of the target is checked, never taken

The project declares one or more known-good SHA-256 digests for its target, a ROM
or an executable. Pass `--target PATH` (`--rom PATH` is the same flag) and the
client streams your file, accepting it if the hash matches any declared entry
(useful for regional revisions or several builds). It records only name, path,
size and hash in `state/rom.json`. None of the file's bytes are copied into the
cache, sent to the server or written to a result row. A bad file fails closed with
a hash-mismatch error.

If you do not pass `--target`, the client says so plainly and carries on with
setup; it does not invent a target or silently skip the requirement.

### 6. The status page and tidy-up

While running, the client serves a small HTML page on `127.0.0.1:7070`, bound to
loopback only. It shows the project, the server, installed assets and their sizes.
Its one action is **Preview tidy-up**, which lists downloaded assets that could be
reclaimed and how many bytes would be freed. **Confirm tidy-up** applies it.
Tidy-up removes only the assets subtree - state, logs and identity survive.

The page is planned for removal. The client is to run from the CLI or a small native window with the minimum fields and the
status, and it is to take over the work loop that only a shell script in the worker image performs today. None of that is
built; see [Client](client.md#planned-one-client-binary-not-built).

### 7. Work is handed out as small recipes

The server keeps a registry of registered `(project, config_hash)` pairs. A worker
asks for a lease:

```
POST /lease  { project, hash, generator, contributor_id, shard_count }
```

The server returns a short-lived signed lease for one shard. Shards are
deterministic: for `n` positions, shard `i` owns every position where
`pos % shard_count == i`. Two workers cannot both claim the same slot, and a job
key commits to the project, config hash, generator, salt and shard index. Results
come back as compact `(key, outcome)` rows - no file bodies - and are idempotent
by `(job_key, row.key)`. Everything is written to an atomic JSONL ledger, and a
signed public metrics feed exposes counts only: jobs leased, rows accepted,
matches, build errors.

### 8. A claimed match is not a match until it is rebuilt

This is the important rule. A contributor's "match" is a claim, not a verdict.
Before a PR is opened, the authoritative gate:

1. refuses unclaimed work or an invalid identity;
2. refuses to trust a cached positive verdict - only negative verdicts with the
   exact matching input hash may be reused;
3. hashes the pinned toolchain directory and requires it to match the config;
4. copies the base tree into a fresh scratch directory and applies the candidate;
5. runs the project's `verify_command` (e.g. `make verify`) with no shell;
6. accepts only a real success, and records the reason and timestamp.

The PR-creation path is the only path that opens a PR. It calls that gate first;
if the gate fails, the creator is never called at all. The PR body carries
`Co-authored-by` attribution and the project/config provenance. A GitHub token,
if used, is read at runtime from a file, a named variable or, when asked, the OS keychain, and is never written to config,
logs, ledgers, result rows or the local state file.

## What it looks like

### Terminal - first run and setup

```
> reddington --repo https://github.com/example/some-decomp
reddington: server https://coordinator.example is not trusted: fingerprint a1b2...;
re-run with --trust-server-fingerprint=a1b2... to approve it

> reddington --repo https://github.com/example/some-decomp \
             --trust-server-fingerprint=a1b2... \
             --target <your copy of the target>
asset compiler: ready (... bytes)
target <name>: verified locally (... bytes, sha256 c3d4...)
status page: http://127.0.0.1:7070/
```

### The local status page

```
Reddington status
Project: some-decomp
Server: https://coordinator.example

Downloaded assets
  - compiler - ... bytes

Tidy up downloaded assets
The tidy-up removes only downloaded assets. State, logs and identity are preserved.
[ Preview tidy-up ]
```

The tidy preview adds a reclaim total and a confirm button:

```
Tidy-up preview
Reclaimable: ... bytes
  - <user data dir>/reddington/assets/.../compiler
[ Confirm tidy-up ]
Back to status
```

### Local files

```
<user data dir>/reddington/
  assets/<project_id>/<config_hash>/<asset_name>   # verified downloads
  state/local.json                                 # URLs, ids, pins, target fingerprint
  state/rom.json                                   # fingerprint only
  state/signing.key                                # server only, 0600
  state/ledger.jsonl                               # server only, atomic JSONL
  logs/
```

### A signed public metrics feed (counts only)

```json
{"projects":[{"project_id":"...","config_hash":"...","jobs_leased":12,
              "rows_accepted":34,"matches":2,"build_errors":1}],
 "total_rows":34,"generated_at_unix":1730000000}
```

### An attributed PR body

```
Reddington: verified match for job-1

Project: some-decomp
Config: <config_hash>
Job: job-1

Co-authored-by: Ada Lovelace <ada@example.org>
```

## What never leaves your machine

The bytes of your copy of the target, your PAT or other credentials, private
compiler paths and the contents of candidate files. The client sends compact
result keys/outcomes and public identifiers; the server never asks for the target
or a token. The optional
agent surface is even more restricted: it can only queue candidates to a local
outbox for the trusted launcher to sign.

## What this build does not yet do

It is important to be precise about the gap between "implemented and tested"
and "running in production". The supported targets and compilers are listed in
the [README](../README.md#what-it-supports).

- No live server has been deployed behind Cloudflare Tunnel and exercised by a
  released client. Tests use in-process servers, fake fetchers and a loopback
  smoke server (see [the smoke test](smoke-test.md)).
- Only implemented generators are in the config allowlist (`permute` and the
  `solve:*` kinds for ROM projects, `flags`, `author`, `seeds` and `permute` for function projects;
  see [Generators](GENERATORS.md)). Other ideas are not advertised.
- Two binaries cover two roles. `reddington` performs contributor setup and the
  status page; `reddington-worker` leases a shard, generates candidates and
  submits signed rows. With `--process` the worker also runs the authoritative
  gate and opens a dry-run attributed PR. Real PR creation needs an explicit
  `--real-pr` and a token source (file, named variable or keyring); no token is bundled or logged.
- There is no Python sidecar. Vector ingestion is implemented in Go; Qdrant,
  Memgraph and Ollama are server-side integration points, not a required client
  dependency.

## What is planned, and not built

The maintainer decided on 2026-12-24 how the client and the server should change. All of it is planned, none of it is built.

- **One client binary** that sets everything up and then runs the loop (ask for work, run the worker code, send a heartbeat
  about every 60 s). The shell loop `open-loop.sh` retires.
- **A forge credential, required.** The client raises each pull request from the volunteer's own fork. The credential stays on
  the volunteer's machine and is never sent to the server, which gates the pull request and merges it. Credit goes to the pull
  request author's login, and the contributor key still signs the results. Keys are approved automatically and rate-limited.
- **A server that manages the project:** persistent leases, a gate on every pull request, landing, progress files, and an
  operator-only web UI. The heartbeat carries ids and progress only.
- **Config:** the server URL is optional, and the coordinator owns the base commit and the list hashes. (The config hash already
  covers the identity fields only, and the project id is `[project] id`.)
- **Compilers:** native Anachron-R `-r` programs on every OS, with the original compiler under Wine as the server's cross-check.
- **Shared MCP:** hosted by the server when it accepts public connections, and the local bridge otherwise.

Open: the GUI toolkit, whether the translator is ported to Go or fetched as a binary, and whether `-r` gives the same verdicts as
the Wine originals. Detail: [Client](client.md#planned-one-client-binary-not-built), [Server](server.md#planned-server-management-not-built),
[Config schema](config-schema.md#config-groups-and-the-optional-server-url-partly-built),
[x86 projects](X86.md#planned-native-compilers-and-the-wine-cross-check-not-built) and
[Tier 1 MCP](mcp.md#planned-a-shared-mcp-not-built).

## Where to go next

- [Config schema](config-schema.md) - every field and validation rule
- [Client](client.md) - all flags, trust prompt, tidy-up, offline bundle
- [Server](server.md) - endpoints, key roles, ledger and metrics
- [Architecture](ARCHITECTURE.md) - component diagram and invariants
- [Protocol](protocol.md) - canonical JSON, signatures, sharding, row format
- [Release signing](release-signing.md) - signed release files and release keys, for the planned auto-update
- [Tier 1 MCP](mcp.md) - optional agent surface and its safety envelope
- [N64 projects (IDO 5.3)](N64-IDO53.md) - compiler assets, ROM gate, generator contract
- [x86 projects](X86.md) - executables matched one function at a time

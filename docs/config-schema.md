# Reddington config schema

Every decomp repository registers itself by adding `.reddington/config.toml` at
its repository root. Reddington clients point at the repository URL; they never
carry project-specific logic.

The schema is implemented in `internal/config` and checked by:

```
reddington-config-check <path-to-config.toml>
```

which prints `project_id` (the `[project] id`), `config_hash` and `hash_version`, and exits `0` on success, `1` on a
parse/validation failure, or `2` on a wrong number of arguments.

```
reddington-config-check project <checkout>
```

checks a whole project checkout, which is what the project's CI runs (see "Committed project files").

> **Placeholder warning.** The example in
> `internal/config/testdata/body-harvest.toml` (an N64 project built with IDO 5.3)
> uses a real public repository URL and its `tools/ido5.3_recomp` compiler directory, but every hex
> digest and the public key are **synthetic placeholders clearly marked in the
> file**. They are shaped so the example validates; they are not real upstream
> pins and must be replaced with computed values before use.

## Parsing

- TOML is decoded with `github.com/pelletier/go-toml/v2` in strict mode
  (`Decoder.DisallowUnknownFields`). Unknown keys/tables, duplicate keys, type
  mismatches, malformed syntax and empty documents are errors.
- `Parse` only decodes. `Load` reads a file, calls `Parse`, then `Validate`.
- Every field below is mandatory unless it says *optional*. Validation errors
  name the offending field, for example `work.shard_count`.

## Tables and fields

### `[project]`

| Field | Type | Rule |
|---|---|---|
| `id` | string | Non-empty URL-safe slug: `^[a-z0-9][a-z0-9._-]*$`. Lowercase only; may contain `.`, `_` and `-` after the first character. |
| `repo` | string | HTTPS URL with a non-empty host. `http://`, bare hostnames and non-URLs are rejected. |
| `base_commit` | string | Exactly 40 or 64 hexadecimal characters (case-insensitive). |

`id` is the project id: the server, the ledger, the clients and the asset cache all use it as it is written here. It is
part of the config hash (see "Canonical bytes, config hash and project id").

### `[rom]`

| Field | Type | Rule |
|---|---|---|
| `name` | string | Bare filename: no `/` or `\`. The ROM file itself is never bundled. |
| `sha256` | array of strings | One or more known-good SHA-256 digests, each exactly 64 lowercase hex chars, with no duplicates. A contributor's ROM is accepted if its hash matches **any** entry. Use this for regional revisions or alternate dumps. |

The client streams the contributor's own file, compares it against the full set,
and records only the fingerprint locally. It never copies or uploads ROM bytes.

### `[server]`

| Field | Type | Rule |
|---|---|---|
| `url` | string | *Optional* (empty means absent). When present, an HTTPS URL with a non-empty host. This is a suggestion; a contributor's local override wins. When the config has none, a client takes the coordinator from `--server` or `REDDINGTON_SERVER` and stops with an error that names both if neither is set. It is not part of the config hash. |
| `public_key` | string | *Optional* (empty means absent). When present, standard or unpadded base64 decoding must yield exactly 32 bytes (an Ed25519 public key). The client enforces it as a signing-key pin: a manifest signed by any other key is refused. `reddington-landing --real` pins the coordinator's key from it too, and refuses to run on a config that has none. Never put a private key or token here. |

### `[toolchain]`

| Field | Type | Rule |
|---|---|---|
| `mode` | string | One of `local`, `server-verify`. |
| `compiler_dir` | string | Repository-relative path. Must not be absolute and must not contain a `..` segment. Both `/` and `\` are treated as separators, so the rule holds on every OS. Example: `tools/ido5.3_recomp`. |
| `compiler_id` | string | Optional human-readable label for the compiler generation. Propagated through manifest, result rows, ledger events and vector payloads. |
| `compiler_dir_sha256` | string | Exactly 64 hexadecimal characters. Hashes the whole identity-bearing directory, not just the compiler executable. |
| `extra_assets` | array of string | Each entry is a bare name: no `/` or `\`, and no `..` substring. |

### `[assets]`

| Field | Type | Rule |
|---|---|---|
| `manifest` | string | Bare filename, no `/` or `\` (the file lives in `.reddington/` next to this config). It maps names to URL, SHA-256, size and unpack rules. |

### `[build]`

| Field | Type | Rule |
|---|---|---|
| `command` | string | Non-empty build command. |
| `verify_command` | string | Non-empty verification command. |
| `match_gate` | string | One of `rom-sha1`, `server`. |

### `[work]`

| Field | Type | Rule |
|---|---|---|
| `generators` | array of string | Non-empty. Every entry must be in the allowlist below. |
| `shard_count` | integer | Strictly greater than zero. |
| `salt` | string | Non-empty hexadecimal string. Changes to it change every candidate key. |
| `functions` | string | *Optional* (required by `func-bytes`). Bare file name of the function list in `.reddington/`. |
| `open` | string | *Optional* (a `func-bytes` project commits one). Bare file name of the open list in `.reddington/`. |
| `symbols` | string | *Optional.* Bare file name of the symbol map in `.reddington/`. |

**No list pins.** The config names the lists and pins none of them. The coordinator serves the SHA-256 of each list at its
base commit in the signed manifest (`functions_sha256`, `open_sha256`, `symbols_sha256`), and every client checks the lists it
reads against those digests (see [Server](server.md#the-base-commit-and-the-lists)). The keys `work.functions_sha256`,
`work.open_sha256` and `work.symbols_sha256` are retired: a config that still carries one is refused with a message that names
each key, says that the coordinator serves the digests, and says to remove the lines. They were never part of the config hash
(version 2), so removing them changes neither the hash nor the project id.

**Generator allowlist** (the single source of truth is
`config.AllowedGenerators`):

```
permute
flags           author          seeds
solve:regs      solve:types     solve:addr      solve:rodata
solve:literals  solve:loops     solve:model     solve:args
```

A project with `build.match_gate = "func-bytes"` (an x86 project, matched one function at a time) may declare only `flags`,
`author`, `seeds` and `permute`, which there [rewrites one function's own source](GENERATORS.md#permute-in-an-x86-project). The
`solve:*` kinds rewrite arbitrary files of the checkout, but the gate
compares only the function's own source, so every such candidate would score a match without changing that source; the
config is refused with an error that says so.

Every listed kind is implemented and end-to-end tested; see
[`GENERATORS.md`](GENERATORS.md) for each kind's exact rewrites.
`solve:pool` and `solve:auto` are deliberately rejected (unsound and
redundant with `permute`), as are `mine-diffs`, `nm-sweep` and any unknown
generator.

### `[landing]`

*Optional.* Without it the project declares no pull request labels. When the table is present it must name at least one.
`reddington-config-check` prints the labels as `pr_labels:` after the hash.

| Field | Type | Rule |
|---|---|---|
| `pr_labels` | array of string | *Optional.* At most 16 labels, each 1 to 100 characters with no surrounding white space or control character, and no two that differ only in case. These are put on every pull request `reddington-landing` opens, for example a version label (`patch`, `minor` or `major`) and a `type/*` label. Each must be defined in the project's repository on the forge (on Gitea, the organization's labels count). A real landing refuses to run when the list is empty. |

The labels are not part of the config hash: they are presentation, so changing them changes nothing about the registration.
The coordinator reads them from the project's config file (`config_path`, which must name the registered project and hash
to `config_hash`) when it starts, and serves them in the signed manifest as `pr_labels`; `reddington-landing` reads them
there for its `--project` and `--config-hash`. A changed label list reaches the coordinator at its next start.

## Committed project files

A project repository commits `.reddington/config.toml` and the files it names. `reddington-config-check project <checkout>`
(for the project's CI) and a coordinator that keeps no clone of the repository (before it registers a project whose entry names
a `config_path`) run the same check, `internal/projectcheck`. The server binary keeps a clone: it checks only the config file
and reads the lists from the clone at the base commit, with the same list rules (see
[Server](server.md#the-base-commit-and-the-lists)).

- the config exists and validates (a retired list pin is refused, see "No list pins");
- a project whose gate works one function at a time (`build.match_gate = "func-bytes"`) names and commits `work.functions`
  and `work.open`: each must exist next to the config and parse. A project of another gate is not required to have either, but
  a list it names is checked in the same way;
- a symbol map the config names (`work.symbols`) exists;
- in the project check only (`reddington-config-check project`): a committed `server.url` does not name a private, loopback
  or link-local address or a one-label name. A committed config names the project's public coordinator; a machine on the LAN
  sets its own with `--server` or `REDDINGTON_SERVER`. The coordinator does not apply this rule to its own `config_path`
  copy, which names it by its LAN address.

Every problem is named in one error. A project that fails is not registered, and the server does not start. A project entry
without a `config_path` is not checked. The check changes nothing about the config hash or the project id. The
coordinator also refuses a `config_path` whose `[project] id` is not the entry's `project_id`.

## Canonical bytes, config hash and project id

A field is hashed when changing it would make results made before the change wrong or not comparable.

- `Canonical(c)` serialises the identity fields of the parsed config (the table below) with `toml.Marshal`, through a
  struct of their own. The first key is `hash_version = 2`. Field and table order follow that struct, not the input file,
  so comments, whitespace and key order cannot affect the bytes. A field that is not in the table is not in the bytes.
  The bytes are not a config file and do not parse back into one.
- `ConfigHash(c)` is the lowercase hex SHA-256 of the canonical bytes (64 hex characters). Changing an identity field
  changes it, so results made before the change are no longer served under the new hash. It is version 2 of the hash
  (`config.HashVersion`). Version 1 was the hash of the whole config, with the base commit, the list pins, the server and
  the labels inside it. It is retired: the coordinator refuses a registration of any other version.
- The project id is `[project] id`, as written. There is no derived id: the old one (`repoSlug(repo)` plus the first 12
  characters of the hash) is gone, and so is `config.ProjectID`. Where a use needs the generation as well as the project,
  it takes the config hash with the id.

| Field | Hashed | Why |
|---|---|---|
| `project.id`, `project.repo` | yes | which project the work is for |
| `target.kind` | yes | a different kind of target is different work |
| `target.sha256`, `rom.sha256` | yes | exactly which binary (in the order written) |
| `toolchain.compiler_id`, `toolchain.compiler_dir_sha256` | yes | which compiler and exact toolset |
| `toolchain.extra_assets` | yes | build inputs; they can change the output (in the order written) |
| `build.command`, `build.verify_command`, `build.match_gate` | yes | how results are made and judged |
| `work.shard_count`, `work.salt` | yes | job keys and shards are computed from them |
| `target.name`, `rom.name` | no | a label; the hashes already pin the binary |
| `toolchain.mode`, `toolchain.runner`, `toolchain.compiler_dir` | no | how and where the tools run, not what they produce |
| `assets.manifest` | no | where to download; the toolset hash pins what arrives |
| `work.generators` | no | a new generator adds jobs; old results stay valid |
| `work.functions`, `work.open`, `work.symbols` and their `_sha256` | no | generation, not identity |
| `project.base_commit` | no | generation |
| `server.url`, `server.public_key` | no | where and whom to trust, not the work |
| `agent.mcp`, `landing.pr_labels` | no | presentation and tooling |

The fields that are not hashed stay in the config and are parsed and validated as before. `internal/config` tests change
one field at a time for every row of this table and check that the hash moves for the "yes" rows and for no other.

**Hash version.** The places that record a config hash for good record its version beside it, as an integer named
`hash_version`: the coordinator's registrations (`projects[].hash_version` in its JSON config file, which must be `2`), the
project directory (`GET /projects`), the signed manifest, every ledger event, and the client's saved state
(`state/local.json`). A ledger row written before the field existed has none, and that means version 1; such rows are read
as they are and never rewritten. Leases, results on the wire, the metrics feed and job keys do not carry it: the ledger rows
the server writes from them do. The hash itself stays 64 hex characters, so the asset cache path
`<project>/<config_hash>/` and the `hash=` query keep their shape.

**Migration.** A project registered with a version 1 hash is refused ("config hash version 0 is not accepted ..."). Run
`reddington-config-check` on its config, put the `config_hash` it prints and `"hash_version": 2` in the coordinator's
entry, and start the coordinator. The entry's `project_id` must be the config's `[project] id`; if the old entry used another
id (the derived one), the project is now known by the new id, and anything keyed on the old id (a contributor's connection, a
worker's `--project-id`) is made again under the new one. The old registration's ledger rows stay in the ledger under the old
hash; they are not counted for the new one.

A client keeps the project id and hash it resolved in `state/local.json`. State saved before hash version 2 has no
`hash_version`; the client drops the saved id and hash and reads the repository's config again, so nothing needs deleting. A
hand-written `project_id` or `config_hash` in that file must say `hash_version = 2` (or `"hash_version": 2`) to be kept.

Golden values for the fixture are in `internal/config/testdata/*.golden`. They
are reviewed in PR and only regenerated with the explicit test flag:

```
go test ./internal/config/... -update
```

## Config groups and the optional server URL (partly built)

The hash groups are built as described above (identity fields only, version 2, one project id). What is still planned
records the maintainer's decisions of 2026-12-24 and 2026-12-25.

**Committed config.** Built: `[server] url` is optional. If the config gives no public hostname, the user sets one with
`--server` or `REDDINGTON_SERVER`.

**Generation.** `base_commit` and the list hashes are generation, not identity. Built: the base commit is state of the
coordinator, kept per registration, served in the manifest and `GET /projects`, and moved by a landing's signed report; the
coordinator reads the lists from its own clone at that commit, computes their SHA-256 itself and serves the digests in the
signed manifest beside `base_commit` (see [Server](server.md#the-base-commit-and-the-lists)). The config pins no list (see "No
list pins"), and the clients take the base and the digests from the verified manifest: the worker checks its lists against
them, and the worker container checks out the served base before every cycle. The `base_commit` of the committed file is read
by no client and not by the coordinator: its initial base is the `base_commit` of its own server config file. The field is still
required by the schema. Still planned: `project.base_commit` leaves the committed config, the base commit is carried in the
heartbeat reply (the heartbeat is not built), and the base and the list hashes are carried on result rows.

## Public boundary

A registered config is public. It may contain only relative paths, bare asset
names and hashes. Absolute paths, `..` traversal, credential-shaped values and
private asset names do not belong here; sealed assets are resolved server-side
by hash to private paths. Secrets (PATs, tokens, private keys) must never be
committed to a config or to any repository file.

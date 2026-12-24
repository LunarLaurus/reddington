# Reddington config schema

Every decomp repository registers itself by adding `.reddington/config.toml` at
its repository root. Reddington clients point at the repository URL; they never
carry project-specific logic.

The schema is implemented in `internal/config` and checked by:

```
reddington-config-check <path-to-config.toml>
```

which prints `project_id` and `config_hash`, and exits `0` on success, `1` on a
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

`id` is the human-readable project slug. The derived identity `project_id`
(described below) is computed from `repo`, not from `id`.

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
| `url` | string | HTTPS URL with a non-empty host. This is a suggestion; a contributor's local override wins. |
| `public_key` | string | *Optional* (empty means absent). When present, standard or unpadded base64 decoding must yield exactly 32 bytes (an Ed25519 public key). The client enforces it as a signing-key pin: a manifest signed by any other key is refused. Never put a private key or token here. |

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

**Generator allowlist** (the single source of truth is
`config.AllowedGenerators`):

```
permute
flags           author          seeds
solve:regs      solve:types     solve:addr      solve:rodata
solve:literals  solve:loops     solve:model     solve:args
```

A project with `build.match_gate = "func-bytes"` (an x86 project, matched one function at a time) may declare only `flags`,
`author` and `seeds`. The tree-wide kinds (`permute` and the `solve:*` kinds) rewrite arbitrary files of the checkout, but the gate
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

The labels are part of the canonical bytes, so changing them changes the config hash. The coordinator reads them from the
project's config file (`config_path`, which must hash to `config_hash`) and serves them in the signed manifest as
`pr_labels`; `reddington-landing` reads them there for its `--project` and `--config-hash`.

## Committed project files

A project repository commits `.reddington/config.toml` and the files it names. `reddington-config-check project <checkout>`
(for the project's CI) and the coordinator (before it registers a project whose entry names a `config_path`) run the same
check, `internal/projectcheck`:

- the config exists and validates;
- a project whose gate works one function at a time (`build.match_gate = "func-bytes"`) names, commits and pins `work.functions`
  and `work.open`: each must exist next to the config, parse, and match its SHA-256. A project of another gate is not required
  to have either, but a list it names is checked in the same way;
- a symbol map the config names (`work.symbols`) exists and matches its pin;
- in the project check only (`reddington-config-check project`): a committed `server.url` does not name a private, loopback
  or link-local address or a one-label name. A committed config names the project's public coordinator; a machine on the LAN
  sets its own with `--server` or `REDDINGTON_SERVER`. The coordinator does not apply this rule to its own `config_path`
  copy, which names it by its LAN address.

Every problem is named in one error. A project that fails is not registered, and the server does not start. A project entry
without a `config_path` is not checked. The check changes nothing about the config hash or the project id.

## Canonical bytes, config hash and project id

- `Canonical(c)` re-serialises the parsed struct with `toml.Marshal`. Field and
  table order follow the struct declaration order above, not the input file, so
  comments, whitespace and key order cannot affect the bytes.
- `ConfigHash(c)` is the lowercase hex SHA-256 of the canonical bytes (64 hex
  characters). Changing any pinned value changes it, so old results become
  stale automatically.
- `repoSlug(repo)` lowercases the URL host and path and collapses every run of
  non-alphanumeric characters to a single `-`, trimming leading/trailing `-`.
  For `https://github.com/example/some-decomp` it is
  `github-com-example-some-decomp`.
- `ProjectID(c)` is `repoSlug(repo) + "-" + first12(ConfigHash)` and is stable
  across runs. A hyphen (not a colon) keeps the derived id compatible with the
  server registry pattern and with Windows paths. It validates the config first
  and fails closed on an invalid config or an un-sluggable repository URL.

Golden values for the fixture are in `internal/config/testdata/*.golden`. They
are reviewed in PR and only regenerated with the explicit test flag:

```
go test ./internal/config/... -update
```

## Planned: three groups and an optional server URL (not built)

Everything in this section is planned, not built. It records the maintainer's decisions of 2026-12-24. Today `[server] url` is
required, and `ConfigHash` is the SHA-256 of the canonical bytes of the whole struct, as described above.

**Committed config.** The config is committed to the project repository. The server URL is an optional field. If the config
gives no public hostname, the user must set one.

**Three groups.**
- Identity, hashed, and it forms the project id: the target hashes, the compiler id, the toolset hash, the build and verify
  commands, and the gate.
- Generation, carried on each result row and not part of the id: `base_commit` and the list hashes.
- Never hashed: the server URL and key, the runner, the compiler path and the MCP settings. Empty optional fields are left
  out.

**Migration.** Changing the hash is a migration. The registrations, `config_hash` on ledger rows, the template goldens and
the workers already running all change with it. How to carry it (a hash version, or a period in which both hashes are
accepted) is not decided.

## Public boundary

A registered config is public. It may contain only relative paths, bare asset
names and hashes. Absolute paths, `..` traversal, credential-shaped values and
private asset names do not belong here; sealed assets are resolved server-side
by hash to private paths. Secrets (PATs, tokens, private keys) must never be
committed to a config or to any repository file.

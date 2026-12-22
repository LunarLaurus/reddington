# Reddington client

One small Go binary. No host Python, Docker, compiler or SDK installation is
required: the client fetches a project's pinned assets on first run, checks
every byte, and caches them for later runs.

## Install and run

Download `reddington` for your platform and run:

```
reddington --repo https://github.com/jaytheham/body-harvest-decompilation
```

The client reads the project's `.reddington/config.toml` from that repository
over HTTPS (GitHub repos use `raw.githubusercontent.com/.../HEAD/...`), hashes
the config, and asks the nominated server for a signed manifest at
`GET /manifest?project=<id>&hash=<config_hash>`. It verifies the signature with
the `server_public_key` inside the signed payload and checks that the manifest's
project id and config hash match its request before installing anything. If the
config declares `[server].public_key`, the recovered key must match that pin
byte-for-byte; a different key (including a rotated server key) fails closed
before any asset is installed. On first use it stops and asks you to approve the
server URL fingerprint; on later runs cached assets that still match their pins
are reused without network access.

Useful flags:

| Flag | Meaning |
|---|---|
| `--repo URL` | decomp repository to contribute to |
| `--server URL` | override the coordinator server URL |
| `--config PATH` | local settings file (URLs, pins, optional offline asset source) |
| `--status-port N` | local status page port, default `7070`, loopback only |
| `--once` | do one setup pass and exit (no status page) |
| `--tidy` | preview the asset tidy-up; add `--confirm-tidy` to apply |
| `--trust-server-fingerprint FP` | explicitly approve a server on first use |
| `--target PATH` | path to **your own** copy of the target (a ROM or an executable); checked against the project's `sha256` set |
| `--rom PATH` | the same as `--target`, kept for existing setups; naming two different files is refused |

Environment variables `REDDINGTON_REPO` and `REDDINGTON_SERVER` work as
alternatives to the flags. Resolution order is:

```
CLI flag > REDDINGTON_* env > local settings in state dir > repo config > built-in default
```

The local settings file is JSON (a simple `key = value` file also works). It
stores only URLs, project/config identifiers, fingerprint pins, optional
offline asset paths and your verified target's fingerprint - never tokens or
credentials.

### Bringing your own copy of the target

The project's config declares `rom.sha256` (a ROM project) or `target.sha256`
(an executable project) as a **set** of known-good hashes, covering regional
dumps or several builds. Pass `--target PATH` once; the client streams your file,
accepts it if it matches any declared hash, and records only the path, size and
hash in local state. The file is never copied into the cache,
uploaded or bundled. A mismatched file is refused with a clear error, and the
authoritative build gate still runs on the trusted node before any PR.

### Status page

While running, open `http://127.0.0.1:7070/`. It lists the project, server,
installed assets and their sizes, and links to a **tidy-up preview**. The
listener is bound only to `127.0.0.1`; it is not exposed to the LAN.

## Trust prompt

A repository config can nominate any server, so the client pins a server
fingerprint on first use. The fingerprint is the SHA-256 of the normalised
server URL (userinfo/credentials are ignored). If the server is new or has
changed, startup stops with:

```
server https://coordinator.example is not trusted: fingerprint <fp>;
re-run with --trust-server-fingerprint=<fp> to approve it
```

Copy that fingerprint into the command once. The pin is written to the local
state file; subsequent launches are silent. Changing the server URL requires a
new explicit approval. Separately, the project's config may declare its
signing key in `[server].public_key`; when it does, the client requires the
manifest's key to equal that pin. A rotated or substituted signing key is
rejected with a clear error even if the URL fingerprint still matches.
Manifest signatures and project/config-hash matches are checked on every run,
and a stale or tampered manifest fails closed.

## Tidy-up

```
reddington --tidy            # dry-run preview: what and how many bytes
reddington --tidy --confirm-tidy   # apply
```

Tidy removes **only** the downloaded-assets subtree. State (including pinned
fingerprints), logs and contributor identity are never touched. The status
page offers the same preview-then-confirm flow at `/tidy`.

## Cache layout

All paths come from the shared `internal/platform` helpers, so they follow the
OS user-data convention (`%AppData%`, `~/Library/Application Support`, XDG):

```
<user data dir>/reddington/
  assets/<project_id>/<config_hash>/<asset_name>   # verified downloads
  state/local.json                                 # settings + fingerprint pins
  logs/                                            # client logs
```

Assets are namespace-isolated by project and config hash: a config change
starts a fresh generation rather than mixing incompatible toolchains. An
asset is downloaded to a temporary file, checked for exact size and SHA-256,
then atomically published into its namespace. A failed or truncated download
never overwrites a previously verified copy.

## Offline / full bundle

For a machine with no network, point `--config` at a local settings file that
sets `assets_manifest` (a local JSON manifest) and `assets_root` (the directory
holding the asset files). The same manifest shape and verifier are used; the
bytes come from `FileFetcher` instead of HTTP. This path makes no network
calls at all.

# Reddington client

One small Go binary. No host Python, Docker, compiler or SDK installation is
required: the client fetches a project's pinned assets on first run, checks
every byte, and caches them for later runs.

## Install and run

`reddington --help` and `reddington-worker help <command>` print the flags and do nothing else
(see [Command line](CLI.md)).

Download the zip for your platform from the project's release page, check it, unpack it and run `reddington` from the
unpacked folder. Nothing is installed.

| Zip | For |
|---|---|
| `reddington-vX.Y.Z-windows-amd64.zip` | Windows, 64-bit |
| `reddington-vX.Y.Z-linux-amd64.zip` | Linux, 64-bit |

Each zip holds `reddington`, `reddington-worker` and `reddington-config-check` (with `.exe` on Windows), `LICENSE`, `NOTICE`
and a short `README.txt`. Next to each zip is a `.sha256` file. Put both in one folder and check the zip before you unpack it:

```
sha256sum -c reddington-vX.Y.Z-linux-amd64.zip.sha256
```

On Windows, run `Get-FileHash reddington-vX.Y.Z-windows-amd64.zip -Algorithm SHA256` in PowerShell and compare the hash with the
one in the `.sha256` file. The zips are built by CI on each release (see [CI](CI.md#client-zips)). Planned, not built: the same
zips on the public GitHub release.

Then run:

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

### The worker's key file

`reddington-worker keygen --seed-file FILE` writes a new submission key to FILE so that only your account can open it.
On Linux and macOS the file has mode 600. On Windows it gets a DACL that is protected from inheritance and allows your
account alone; the DACL is set in the same call that creates the file and read back after the key is written. If the file
is not owner-only, keygen removes it and fails. On Windows the folder must be on an NTFS volume, because FAT, exFAT and
network volumes may keep no ACLs.

A key that `keygen` made on Windows before this fix kept its folder's ACL, which can let other users read it. To check
one, run `icacls FILE`. A key made now lists one line, your own account with `(F)`. An older key usually lists inherited
`(I)` lines too. Lines for your own account, `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` are no leak. If it lists
any other account, such as `Everyone`, `BUILTIN\Users` or `Authenticated Users`, make a new key with `keygen` and
register its public key: another user may already have read the old one.

The contributor key file that `connect` keeps (`--contributor-key-file`, or the default file in your state folder) is
now written the same way, owner-only. Check one written on Windows before this fix with the same `icacls` rule. If it fails, delete it and run `connect` again, so that the operator approves a new key.

On Windows, a key or token file that another account can open is now refused when it is read: the contributor key file,
and any file named by `--submission-key-file`, `--pr-token-file` or a landing token or seed flag. The refusal names the
fix, `icacls "FILE" /inheritance:r /grant:r "%USERNAME%:F"` (in cmd). If others could read the file before, replace the
key or token too.

### Status page

While running, open `http://127.0.0.1:7070/`. It lists the project, server,
installed assets and their sizes, and links to a **tidy-up preview**. The
listener is bound only to `127.0.0.1`; it is not exposed to the LAN.

The page is planned for removal; see [Planned: one client binary](#planned-one-client-binary-not-built).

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

## Planned: one client binary (not built)

Everything in this section is planned, not built. It records the maintainer's decisions of 2026-12-24. Nothing here
describes what the code does today.

**What exists today.** `reddington` sets up assets and checks the target, then serves the status page. `reddington-worker`
does one function per run (`connect`, `preflight`, `keygen` and `manifest` are its other commands; `manifest` prints the
verified base commit and list digests of the coordinator's signed manifest, which the worker container checks out before
every cycle). The loop that walks the open list,
asks `/bands` and `/packet` and starts the worker once per function exists only as shell, `docker/worker-x86/open-loop.sh`
inside the worker-x86 image. CI publishes two Docker images and, on each release, a Windows and a Linux zip of today's client
commands (see [Install and run](#install-and-run)).

**One binary.** `reddington` does the setup, then runs the loop itself in Go: it asks the server for work, runs the worker
code in the same process and sends heartbeats (see [the server](server.md#planned-server-management-not-built)).
`open-loop.sh` retires.

**Interface.** The client runs from the CLI, or from a small native Go window with the minimum fields and the status. The
CLI prints the status, for headless use. The local web page on port 7070 is removed, together with `--status-port`. The GUI
toolkit is not chosen; cgo is the open trade-off, because the release builds are cgo-free today.

**Install directory.** The default is the OS user cache directory. In the window the path field is pre-filled and can be
edited. A `--portable` flag, or a checkbox that greys out the field, puts everything in a folder beside the binary, so that
deleting that one folder removes everything. (Today the assets live under the user config directory, as described above.)

**Forge credential, required.** To run, the client needs a credential for the project's forge: a GitHub OAuth login or token,
or a git user and password or token for Gitea, GitLab and others. The client raises each pull request from the volunteer's
own fork. The credential stays on the volunteer's machine and is never sent to the Reddington server. Credit goes to the pull
request author's login; the contributor key still signs the results. (Today a pull request token is opt-in, only for
`reddington-worker --process --real-pr`, and the trusted node opens the PR.)

**Contributor keys.** Each key is an ed25519 pair made on the volunteer's machine. A public key is approved automatically and
rate-limited: 5 a day at first, then 5 more for each verified KB, up to 100, counted per forge login across that person's keys and machines. A project may set its own limits in its config. The operator can block a key. (Today the operator
approves each key by hand with `reddington-server approve`.)

**Pull requests.** One pull request per client run, holding at most 25 gated matches. Every pull request carries the
regenerated `functions.toml` and `STATUS.md`. By default the client makes them itself, in Go. For major contributors the
server may supply them instead; that is tentative. The server confirms them at gate time, and a pull request whose files
go stale after another merge is refreshed. The required `check` of each decomp repo stays strict.

**Compilers.** The client runs native Anachron-R `-r` programs on every OS, with no Wine or WSL. It builds the `-r` program
itself from the user's compiler copy. See [x86 projects](X86.md#planned-native-compilers-and-the-wine-cross-check-not-built).

**Releases.** Gitea CI cross-compiles Windows and Linux zips on each tag, and the one-way export attaches them to the public
GitHub release.

**macOS.** Planned and unverified. The Go client cross-builds for it, but the GUI on macOS is unverified and the Anachron-R
`-r` programs need a macOS target.

**MCP.** The MCP is shared: the server hosts it when it accepts public connections, and otherwise the client builds and runs
the local bridge. See [Tier 1 MCP](mcp.md#planned-a-shared-mcp-not-built).

**Config.** The server URL is an optional config field (built), and the base commit and list hashes come from the server
(the config hash already covers the identity fields only, and the project id is `[project] id`). See
[the config schema](config-schema.md#config-groups-and-the-optional-server-url-partly-built). If the config names no
public hostname, the user must set one.

**Open decisions.** The GUI toolkit. Whether the translator is ported to Go or fetched as a binary. Whether the `-r`
programs give the same verdicts as the Wine originals on the matched functions.

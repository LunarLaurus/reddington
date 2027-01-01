# Reddington

A contribution commons for decompilation. If a game-decomp project needs thousands
of small, checkable experiments, Reddington lets many volunteers lend their spare
CPU and memory without needing to install compilers, Python or an AI assistant.

The project is named after Raymond Reddington from *The Blacklist*: he hands over
one bounded case at a time, works through specialists, and only crosses a name off
the list when the work is real. Here the "cases" are decompilation jobs, the
specialists are contributors' machines, and the proof is a real build on a trusted
node.

## The idea in 30 seconds

1. A decomp team adds one small file, `.reddington/config.toml`, to its own repo.
   It says which compiler, which target hashes (a ROM or an executable), which build
   command and which server to use.
2. You run one small Go program and point it at that repo. It downloads the pinned
   tools, checks every byte, and verifies your own copy of the target by hash. It never
   copies or uploads it.
3. The server hands out small jobs and collects compact result rows. A claimed match
   is **not** final: the trusted node rebuilds it in a clean tree before an
   attributed pull request is opened.

| Decomp repo (public) | Your machine | Trusted server |
|---|---|---|
| `.reddington/config.toml` and asset pins (no ROM, no secrets) | The `reddington` client: assets, ROM, local status page on 127.0.0.1:7070 | Signed manifest, leases, results, ledger, metrics on 127.0.0.1:7071 (a public tunnel is planned) |

The client reads the repo's config, then exchanges signed manifests, leases and results with the server.

## What it looks like

The local status page shown below is to be removed: the client is to run from the CLI or a small native window instead
(see [Planned](#planned-not-built)). The CLI flow stays.

First run, before the server is trusted:

```
> reddington --repo https://github.com/example/some-decomp
reddington: server https://coordinator.example is not trusted: fingerprint a1b2...;
re-run with --trust-server-fingerprint=a1b2... to approve it
```

Approve it once, supply your own copy of the target (the ROM or executable the
project names), and leave the window open:

```
> reddington --repo https://github.com/example/some-decomp \
             --trust-server-fingerprint=a1b2... \
             --target <your copy of the target>
asset compiler: ready (... bytes)
target <name>: verified locally (... bytes, sha256 c3d4...)
status page: http://127.0.0.1:7070/
```

Open that address in a browser and you get a small, plain page with no login, no
telemetry and no JavaScript:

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

The preview shows what would be removed and how many bytes would be reclaimed;
a **Confirm tidy-up** button applies it. It never touches your settings, pins,
logs or identity. Locally you get the same flow with `reddington --tidy` and
`reddington --tidy --confirm-tidy`.

Files live in one OS-appropriate user-data folder:

```
<user data dir>/reddington/
  assets/<project_id>/<config_hash>/<asset_name>   # verified downloads
  state/local.json                                 # URLs, ids, fingerprint pins
  state/rom.json                                   # the target's fingerprint only, never its bytes
  logs/
```

## Install

Each release has a zip for Windows and one for Linux (64-bit), built by CI, with a `.sha256` file beside each. A zip holds
`reddington`, `reddington-worker`, `reddington-config-check`, `LICENSE`, `NOTICE` and a short `README.txt`. Unpack it anywhere;
nothing is installed. Check it first with `sha256sum -c <zip name>.sha256`. See [Client](docs/client.md#install-and-run) for the
names and the Windows check, and [CI](docs/CI.md#client-zips) for how they are built. Planned, not built: the same zips on the
public GitHub release.

The project tools, `reddington-tools`, are on each release of the public GitHub mirror as one binary each for Windows amd64,
Linux amd64 and macOS arm64, with a `.sha256` file beside each and a release file signed with Reddington's release key. The
release public key is committed as `release/release-key.pub`; [Release signing](docs/release-signing.md#verifying-a-reddington-download)
shows how a project pins it and checks a download with `reddington-release verify`.

## Try it

```sh
reddington-config-check path/to/config.toml       # prints project_id, config_hash and hash_version
reddington-config-check project path/to/checkout  # checks a project's committed files (its CI runs this)
reddington --repo <decomp repo> --target <your copy>  # set up and show the status page
reddington --tidy                                 # preview asset clean-up
reddington-server --config path/to/server.json    # trusted coordinator (loopback)
reddington-worker --config path/to/config.toml \
                   --tree path/to/checkout --contributor <id>   # lease, generate, submit
reddington-landing --batch <rounds output> --release-tag v1.2.3 ...   # land fleet matches (dry run unless --real)
reddington-release verify --file release.json --root-key root.pub --release-key release.pub   # check a signed release
reddington-tools progress --status STATUS.md       # a project's figures, checked against its source headers
reddington-tools function-list --check             # the committed function list is current
reddington tools function-list --open --write --out open.toml   # the OPEN functions, for regress --scores to score
reddington-tools public-check --history            # nothing that must not be public, in any commit
reddington-x86gate <command> ...                   # the x86 function gate: regress, libmatch, rounds and more
```

`reddington-tools` holds the checks and reports a decompilation project runs in its own CI (see
[Project tools](docs/TOOLS.md)). `reddington-x86gate` compares a compiled function with the target, byte for byte (see
[the x86 gate](docs/X86-GATE.md) and [x86 projects](docs/X86.md)).

A function whose purpose is worked out can be given a guessed name with `reddington-x86gate name`: a comment above the
definition keeps its address name and says where the name came from and how sure it is (see
[guessed names](docs/X86-GATE.md#name-guessed-function-names)).

`reddington-landing` is for the operator of a project: it lands functions that `reddington-x86gate rounds` proved, as one
pull request that it merges when the project's check is green. The project's repository must allow merge commits (see
[Landing](docs/LANDING.md#requirement-merge-commits)). A real run trusts the coordinator's manifest only when it is signed by the
key the project's own config pins (`[server] public_key` on the base branch), and refuses a project that pins none. See
[Landing](docs/LANDING.md#labels).

`reddington verifier` runs on the server host and gates a project's pull requests: it compiles the changed sources in a
container with no network and no token, refuses what gains nothing or loses a match, and posts the `reddington/gate`
status. It is a dry run unless `--real`, and it merges nothing. See [the verifier](docs/VERIFIER.md).

A project commits `.reddington/config.toml` and the lists it names. `reddington-config-check project` checks them, and the
coordinator runs the same check before it registers a project. See
[Committed project files](docs/config-schema.md#committed-project-files). The config pins no list: the coordinator serves the
base commit and the SHA-256 of each list in its signed manifest, and the worker checks the lists it reads against them (see
[Server](docs/server.md#the-base-commit-and-the-lists)).

The worker takes its submission key at runtime from the environment or a key file, or from the OS keychain when you pass
`--use-keyring`. With
`--process` it also runs the authoritative build gate and publishes a dry-run
attributed PR; `--real-pr` is an explicit opt-in that needs a token source: a mode 600 file (`--pr-token-file`), an environment variable
named by `--pr-token-env`, or the OS keyring with `--pr-use-keyring` (see docs/settings.md).

See [How it works](docs/how-it-works.md) for the full plain-language walkthrough,
including what stays on your machine and what happens before a PR is opened.

## What it supports

A project is supported when Reddington can fetch its pinned compiler, build a candidate
and say, byte for byte, whether it reproduces the original. Anything not in this table
is not supported, even where some code for it exists.

| Target | Compiler | Object format | Unit of work | State |
|---|---|---|---|---|
| N64 ROM (MIPS) | IDO 5.3, the open recompilation | ELF | the whole ROM, rebuilt in a clean tree (`rom-sha1` gate) | Working. |
| Win32 PE executable (x86) | Borland C++ 4.02 and 4.52 (`bcc32`; profiles `borland-4.02`, `borland-4.52`) | OMF | one function at its address (`func-bytes` gate) | Working. Native on Windows, or through Wine on Linux. |
| Win32 PE executable (x86) | Microsoft Visual C++ 4.1, 5.0 SP3, 6.0 (the release build and the 8447, 8799 and 8966 back ends; SP5 with Processor Pack 5) and .NET 2003 (`cl.exe`; profiles `msvc-4.1`, `msvc-5.0-sp3`, `msvc-6.0-8168`, `msvc-6.0-8447`, `msvc-6.0-8799`, `msvc-6.0-8966`, `msvc-6.0-sp5pp`, `msvc-7.1`), or Anachron-R's recompiled 5.0 and 6.0 | COFF | one function | In use on three projects (see [Used on](#used-on)). Not complete: references into the object's own sections are masked for COFF, and COMDAT sections and exception-handling tables are not compared yet (see [x86 projects](docs/X86.md#msvc-what-is-still-to-do)). |
| Win16 NE executable (x86, 16-bit) | Microsoft C/C++ 7.0, run as Anachron-R's recompiled `msc7-r` (profile `msc-7.0`) | OMF | one function at its `segment:offset` | In use on one program (SimAnt's `SIMANTW.EXE`). Every reference is resolved, not masked (see [16-bit Windows programs](docs/X86.md#16-bit-windows-programs)). |
| Win32 (x86) | Microsoft 386 C Compiler 6.00 of December 1991, recompiled (profile `msc-6.0-386`) | OMF | one function | A profile only: no project uses it yet. |
| Win16 NE executable (x86, 16-bit), functions written by hand | Microsoft Macro Assembler 5.10 and 6.15, run as Anachron-R's recompilations (profiles `masm-5.10`, `masm-6.15`) | OMF | one function at its `segment:offset` | Judged by the program's bytes: a function with no sign of hand-written code is refused. Both profiles are covered by unit tests only. |
| Win32 (x86), functions written by hand | Microsoft Macro Assembler 5 of Windows NT, recompiled (profile `masm-5.nt`) | OMF | one function, or routines that jump to each other's entry | A profile only: no project uses it yet. |

The gate also knows other Borland compilers by name only (Borland C++ 4.0 to 5.02, C++Builder 1 to 6, the free 5.5
tools, and the 16-bit Borland C++ 2.0 and 3.1 and Turbo C): no copy of them has been run through the gate, so they are not
supported.

Generators: `permute` and the `solve:*` kinds for ROM projects; `flags` (compiler
switch sets), `author` (one source an agent wrote), `seeds` and `permute` (every single
rewrite of one source) for function projects. See
[Generators](docs/GENERATORS.md).

Across every project: a signed protocol, an asset cache with pinned hashes (archive.org,
raw file or git storage links, ZIP, tar.gz and ISO 9660 images), the client and its
status page, the server control plane, a worker that leases, generates and submits
signed rows, authoritative verification on a trusted node, attribution and gated
dry-run pull requests, public metrics and vector ingest. The base client is AI-free
and needs no host Python, Docker or compiler.

Not yet: a live deployment behind the tunnel exercised by a released client. A
credential-free binary smoke test exists; no real ROM, executable or token is bundled.

## Planned (not built)

Nothing in this section works yet. It records the maintainer's decisions of 2026-12-24; the linked pages give the detail.

- **A client and a server.** The client is one Go binary that sets everything up and then runs the work loop itself, so the
  shell loop `docker/worker-x86/open-loop.sh` retires. It runs from the CLI or a small native Go window, and the local web
  page on 7070 is removed. By default it installs under the OS user cache directory, with a portable mode that keeps
  everything in one folder beside the binary. See [Client](docs/client.md#planned-one-client-binary-not-built).
- **A forge credential.** The client needs one to run (a GitHub login or token, or a git user and password or token for
  other forges). It raises pull requests from the volunteer's own fork and never sends the credential to the server.
  Contributor keys are approved automatically and rate-limited.
- **The server manages the project.** Leases persist, the client sends a heartbeat about every 60 s, the server lands
  every pull request its [verifier](docs/VERIFIER.md) passes (the gating is built) and keeps the progress files, and the operator gets a web UI. See
  [Server](docs/server.md#planned-server-management-not-built).
- **Config.** The config hash covers the identity fields only and the project id is `[project] id` (built, hash version 2; see
  [Config schema](docs/config-schema.md#canonical-bytes-config-hash-and-project-id)), and the coordinator owns the base commit
  (built: it keeps a clone of each project, reads the lists at the base and moves the base when a landing merges; see
  [Server](docs/server.md#the-base-commit-and-the-lists)), and clients take the base commit and list hashes from the server
  (built: the config pins no list). Still planned: the server URL becomes optional and `project.base_commit` leaves the
  committed config. See
  [Config schema](docs/config-schema.md#config-groups-and-the-optional-server-url-partly-built).
- **Native compilers.** Built: the gate runs Anachron-R's recompiled programs (C/C++ 7.0, Visual C++ 5.0 and 6.0, the 386 C
  6.00) as native programs, without Wine. Still planned: the same on every OS, and the server's cross-check of their verdicts
  against the original compiler under Wine. See [x86 projects](docs/X86.md#planned-native-compilers-and-the-wine-cross-check-not-built).
- **Releases and MCP.** CI builds the Windows and Linux client zips on the Gitea release, and each release tag is published
  to the public GitHub mirror with the signed `reddington-tools` binaries (see [Install](#install)). Still planned: the client
  zips on the GitHub release. The MCP is shared by the server where it accepts public connections. See [Tier 1 MCP](docs/mcp.md#planned-a-shared-mcp-not-built).
- **Auto-update.** The client installs a new release by itself between functions and rolls back if it fails, and the server
  redeploys after its idle check. Built: only the signing library and the `reddington-release` command (signed release
  files, root-signed key changes, revocations and unblocks, the checks a client makes, and the signed `reddington-tools`
  release that projects verify). Nothing downloads, installs or
  advertises a release yet. See [Release signing](docs/release-signing.md).

Open: the GUI toolkit, whether the translator is ported to Go or fetched as a binary, and whether the native compilers give
the same verdicts as the Wine originals.

## Used on

Reddington is not tied to any one project. It has been used on:

| Project | Target and compiler | Progress |
|---|---|---|
| [Body Harvest](https://github.com/jaytheham/body-harvest-decompilation) | N64 ROM, IDO 5.3 | Complete. |
| [Widget Workshop](https://github.com/LunarLaurus/widget-workshop-decomp) | Win95 executable, Borland C++ 4.52 | 1,098 functions, 17.67 percent of the main line's bytes. |
| [True Love](https://github.com/LunarLaurus/true-love-decomp) | Win32 executable, Visual C++ 6.0 (`msvc-6.0-8168`) | 439 functions, 13.59 percent. |
| [SimAnt](https://github.com/LunarLaurus/simant-decomp) | The Win32 launcher `SIMANT.EXE`, Visual C++ 5.0 SP3; the 16-bit game `SIMANTW.EXE`, C/C++ 7.0 | Launcher 570 functions, 46.40 percent; game 258 functions. |
| [SWAT 2](https://github.com/LunarLaurus/swat2-decomp) | Win32 executable, Visual C++ 5.0 SP3 | 950 functions, 2.11 percent. |

The x86 figures are each project's own `STATUS.md` on its `main` branch on 2026-12-25 (functions whose header says MATCH,
and their share of the bytes of the main line below the run-time library), which `reddington-tools progress` checks against
the source headers. Nothing updates this table; each row is as of its date.

## Docs

| Document | What it answers |
|---|---|
| [How it works](docs/how-it-works.md) | Plain-language walkthrough and screenshots-in-text |
| [Config schema](docs/config-schema.md) | What a decomp repo must put in `config.toml` |
| [Quickstart](docs/quickstart.md) | Contributor walkthrough: download, first run, tidy-up |
| [Client](docs/client.md) | Flags, trust prompt, tidy-up, offline bundle |
| [Working on a project](docs/working-on-a-project.md) | Branches, what counts as progress, and Reddington's faults |
| [Server](docs/server.md) | Endpoints, keys, ledger and metrics |
| [Architecture](docs/ARCHITECTURE.md) | The components, how data flows through them, and the invariants |
| [Protocol](docs/protocol.md) | Canonical JSON, signatures, sharding, rows |
| [Release signing](docs/release-signing.md) | The signed release file, the release and root keys, and every refusal |
| [x86 projects](docs/X86.md) | How an executable project joins: config, assets, agents |
| [Project tools](docs/TOOLS.md) | `reddington-tools`: the checks and reports a decompilation project runs, as one native program |
| [Command line](docs/CLI.md) | The one binary, arguments, help, `--update`, `--update-from` and the refresh after an update |
| [x86 gate](docs/X86-GATE.md) | What the function gate compares and how it reports |
| [MIPS gate](docs/MIPS-GATE.md) | The function gate for PS2 and N64 programs |
| [Verifier](docs/VERIFIER.md) | How a project's pull requests are gated, the verdict, author limits and isolation |
| [Legacy x86 compilers](docs/X86-COMPILERS.md) | Telling MSVC and Borland builds apart, switches that change the code, x87 and calling conventions |
| [x86 deployment](docs/DEPLOYMENT-X86.md) | The x86 worker container on a shared host |
| [Generators](docs/GENERATORS.md) | What each generator produces and its rules |
| [Tier 1 MCP](docs/mcp.md) | Optional agent surface - candidates only, no match credit |
| [N64 projects (IDO 5.3)](docs/N64-IDO53.md) | The IDO 5.3 compiler assets, the ROM gate and the generator contract |

## Licence

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).

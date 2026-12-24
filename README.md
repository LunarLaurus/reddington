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

```
decomp repo (public)          your machine                  trusted server
┌──────────────────────┐      ┌───────────────────┐         ┌────────────────────┐
│ .reddington/config.  │ ───▶ │ reddington client │  ─────▶ │ signed manifest    │
│ toml + asset pins    │      │ assets, ROM,      │         │ leases, results,   │
│ (no ROM, no secrets) │      │ local status page │  ◀───── │ ledger, metrics    │
└──────────────────────┘      └───────────────────┘         └────────────────────┘
                                   127.0.0.1:7070           127.0.0.1:7071
                                                            behind a tunnel
```

## What it looks like

First run, before the server is trusted:

```
> reddington --repo https://github.com/example/some-decomp
reddington: server https://coordinator.example is not trusted: fingerprint a1b2…;
re-run with --trust-server-fingerprint=a1b2… to approve it
```

Approve it once, supply your own copy of the target (the ROM or executable the
project names), and leave the window open:

```
> reddington --repo https://github.com/example/some-decomp \
             --trust-server-fingerprint=a1b2… \
             --target <your copy of the target>
asset compiler: ready (… bytes)
target <name>: verified locally (… bytes, sha256 c3d4…)
status page: http://127.0.0.1:7070/
```

Open that address in a browser and you get a small, plain page with no login, no
telemetry and no JavaScript:

```
Reddington status
Project: github-com-example-some-decomp-d1c54e1a4542
Server: https://coordinator.example

Downloaded assets
  • compiler - … bytes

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

## Try it

```sh
reddington-config-check path/to/config.toml       # prints project_id and config_hash
reddington --repo <decomp repo> --target <your copy>  # set up and show the status page
reddington --tidy                                 # preview asset clean-up
reddington-server --config path/to/server.json    # trusted coordinator (loopback)
reddington-worker --config path/to/config.toml \
                   --tree path/to/checkout --contributor <id>   # lease, generate, submit
```

The worker takes its submission key from the OS keychain at runtime. With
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
| Win32 PE executable (x86) | Borland C++ 4.5x (`bcc32`) | OMF | one function at its address (`func-bytes` gate) | Working. Native on Windows, or through Wine on Linux. |
| Win32 PE executable (x86) | Microsoft Visual C++ (`cl.exe`) | COFF | one function | **Not supported.** A command-line description and a COFF reader exist and pass tests on synthetic objects only. No MSVC compiler has been pinned, fetched or run against a real title. |

Generators: `permute` and the `solve:*` kinds for ROM projects; `flags` (compiler
switch sets) and `author` (one source an agent wrote) for function projects. See
[Generators](docs/GENERATORS.md).

Across every project: a signed protocol, an asset cache with pinned hashes (archive.org,
raw file or git storage links, ZIP, tar.gz and ISO 9660 images), the client and its
status page, the server control plane, a worker that leases, generates and submits
signed rows, authoritative verification on a trusted node, attribution and gated
dry-run pull requests, public metrics and vector ingest. The base client is AI-free
and needs no host Python, Docker or compiler.

Not yet: a live deployment behind the tunnel exercised by a released client. A
credential-free binary smoke test exists; no real ROM, executable or token is bundled.

## Used on

Reddington is not tied to any one project. It has been used on:

| Project | Target and compiler | Progress |
|---|---|---|
| [Body Harvest](https://github.com/jaytheham/body-harvest-decompilation) | N64 ROM, IDO 5.3 | Complete. |
| [Widget Workshop](https://github.com/LunarLaurus/widget-workshop-decomp) | Win95 executable, Borland C++ 4.52 | In progress. On 2026-12-22 the gate checked the 848 functions the project lists and passed 733. The project's own figures are in its `STATUS.md`. |

The figures are measured by hand with `reddington-x86gate regress` (see
[the x86 gate](docs/X86-GATE.md)) and dated; nothing updates them.

## Docs

| Document | What it answers |
|---|---|
| [How it works](docs/how-it-works.md) | Plain-language walkthrough and screenshots-in-text |
| [Config schema](docs/config-schema.md) | What a decomp repo must put in `config.toml` |
| [Quickstart](docs/quickstart.md) | Contributor walkthrough: download, first run, tidy-up |
| [Client](docs/client.md) | Flags, trust prompt, tidy-up, offline bundle |
| [Server](docs/server.md) | Endpoints, keys, ledger and metrics |
| [Architecture](docs/ARCHITECTURE.md) | Component diagram and invariants |
| [Protocol](docs/protocol.md) | Canonical JSON, signatures, sharding, rows |
| [x86 projects](docs/X86.md) | How an executable project joins: config, assets, agents |
| [x86 gate](docs/X86-GATE.md) | What the function gate compares and how it reports |
| [Legacy x86 compilers](docs/X86-COMPILERS.md) | Telling MSVC and Borland builds apart, switches that change the code, x87 and calling conventions |
| [x86 deployment](docs/DEPLOYMENT-X86.md) | The x86 worker container on a shared host |
| [Generators](docs/GENERATORS.md) | What each generator produces and its rules |
| [Tier 1 MCP](docs/mcp.md) | Optional agent surface - candidates only, no match credit |
| [N64 projects (IDO 5.3)](docs/N64-IDO53.md) | The IDO 5.3 compiler assets, the ROM gate and the generator contract |

## Licence

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).

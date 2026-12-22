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
   It says which compiler, which ROM hashes, which build command and which server to use.
2. You run one small Go program and point it at that repo. It downloads the pinned
   tools, checks every byte, and verifies your own ROM by hash — it never copies or
   uploads the ROM.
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
> reddington --repo https://github.com/jaytheham/body-harvest-decompilation
reddington: server https://coordinator.example is not trusted: fingerprint a1b2…;
re-run with --trust-server-fingerprint=a1b2… to approve it
```

Approve it once, supply your own ROM, and leave the window open:

```
> reddington --repo https://github.com/jaytheham/body-harvest-decompilation \
             --trust-server-fingerprint=a1b2… \
             --rom D:\roms\baserom.us.z64
asset ido5.3_recomp: ready (8941696 bytes)
ROM baserom.us.z64: verified locally (33554432 bytes, sha256 c3d4…)
status page: http://127.0.0.1:7070/
```

Open that address in a browser and you get a small, plain page — no login, no
telemetry, no JavaScript:

```
Reddington status
Project: github-com-jaytheham-body-harvest-decompilation-d1c54e1a4542
Server: https://coordinator.example

Downloaded assets
  • ido5.3_recomp — 8941696 bytes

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
  state/rom.json                                   # ROM fingerprint only, never ROM bytes
  logs/
```

## Try it

```sh
reddington-config-check path/to/config.toml       # prints project_id and config_hash
reddington --repo <decomp repo> --rom <your ROM>  # set up and show the status page
reddington --tidy                                 # preview asset clean-up
reddington-server --config path/to/server.json    # trusted coordinator (loopback)
reddington-worker --config path/to/config.toml \
                   --tree path/to/checkout --contributor <id>   # lease, generate, submit
```

The worker takes its submission key from the OS keychain at runtime. With
`--process` it also runs the authoritative build gate and publishes a dry-run
attributed PR; `--real-pr` is an explicit opt-in that needs a keyring token.

See [How it works](docs/how-it-works.md) for the full plain-language walkthrough,
including what stays on your machine and what happens before a PR is opened.

## Honest status

- Implemented and tested: config, signed protocol, asset cache, client setup and
  status page, server control plane, ROM verification, a worker that leases,
  generates with `permute` and submits signed rows, authoritative verification,
  attribution and gated dry-run PR creation, public metrics and vector ingest.
- Not yet: a real known-good ROM hash and base commit for Body Harvest (those
  remain owner-supplied placeholders), a live deployment behind the tunnel, and
  any generator beyond `permute`. A credential-free binary smoke test exists;
  no real ROM or PAT is bundled.
- The base client is AI-free and needs no host Python, Docker or compiler.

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
| [Tier 1 MCP](docs/mcp.md) | Optional agent surface — candidates only, no match credit |
| [Body Harvest](docs/bodymarvest.md) | Pilot project facts and known gaps |

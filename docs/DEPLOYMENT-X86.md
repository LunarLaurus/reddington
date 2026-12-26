# Running the x86 worker on a Linux host

The x86 worker is a container that holds the Reddington worker, the x86 gate and Wine. It does not hold a compiler, a game file
or a secret. You put the compiler and your own copy of the target executable into a Docker volume, and you pass the
submission key in the environment. See `docs/X86.md` for the design.

This page describes the container route, which is how x86 work runs today. The planned desktop client (one binary, no
container) is described in [the client](client.md#planned-one-client-binary-not-built); it is not built.

Files involved:

| File | Purpose |
|---|---|
| `docker/worker-x86/Dockerfile` | the image (two stages: Go build, then Debian 12 slim with Wine) |
| `docker/worker-x86/entrypoint.sh` | checks the settings, prepares the Wine prefix, clones the project, runs the worker |
| `docker-compose.worker-x86.yml` | one capped service |
| `scripts/worker-x86/build.sh` | builds the image |
| `scripts/worker-x86/run.sh` | the same service with plain `docker run`, printing the caps it applied |
| `scripts/worker-x86/stage-compiler.sh` | copies a folder or file into the data volume, read-only |
| `docker/worker-x86/compiler.sh` | finds or fetches the compiler at start; stops with a clear error when there is none |
| `cmd/reddington-assets` | `reddington-assets install`: downloads a manifest's assets, checks them, unpacks them (in the image) |
| `scripts/worker-x86/idle-check.sh`, `regress.sh` | the idle check, and the capped, idle-gated regress of the matched list |
| `docs/templates/widget-workshop/` | the host config and asset manifest templates of one Borland project, a worked example |
| `docs/templates/swat2/`, `simant/`, `true-love/` | the host config template of each Visual C++ project |

## 1. Get the image

CI builds and publishes the image. A host never builds it: it pulls it.

```sh
docker pull registry.example.com/reddington/reddington-worker-x86:latest
```

`scripts/worker-x86/build.sh` is for working on the image itself on a development machine. Do not run it on a fleet host.

The gate (`cmd/reddington-x86gate`) is built when its source is in the tree. If it is not, the build still succeeds, the image has
no gate, and the container prints a warning at start. CI publishes a new image once the gate lands.

The Wine prefix is created at build time in `/opt/wineprefix-seed`. The build first tries a pure 32-bit prefix
(`WINEARCH=win32`) and falls back to a mixed prefix if this Wine build refuses it. The result is written to
`/opt/wineprefix-seed/.arch`, so you can check which one you got:

```sh
docker run --rm --entrypoint cat registry.example.com/reddington/reddington-worker-x86:latest /opt/wineprefix-seed/.arch
# win32 = pure 32-bit prefix; win64 = the mixed fallback
```

The root filesystem is read-only at run time, so on first start the entrypoint copies the seed into the data volume
(`/data/wineprefix`) and Wine uses that copy.

## 2. Seed the volume

The data volume `reddington-worker-x86-data` is mounted at `/data`. It holds:

| Path | Contents |
|---|---|
| `/data/compiler` | a compiler folder you staged by hand (optional, see "A host for a Borland project" for the fetched one) |
| `/data/assets` | assets fetched by `reddington-assets`: the download and `unpacked/<name>/` |
| `/data/assets.json` | the asset manifest, when you keep it in the volume (optional) |
| `/data/config.toml` | the project config filled in on this host (section 3); preferred over the checkout's |
| `/data/target` | your own copy of the target executable, copied there by you |
| `/data/tree` | the project checkout (made by the entrypoint) |
| `/data/wineprefix` | the Wine prefix (made by the entrypoint) |
| `/data/xdg`, `/data/home` | the worker's cache, config and state (`XDG_*` and `HOME` point here because the root filesystem is read-only) |

Seed the compiler and the target from files you already have on this host. Nothing is downloaded, and nothing goes into the image:

```sh
scripts/worker-x86/stage-compiler.sh /path/to/compiler-folder compiler
scripts/worker-x86/stage-compiler.sh /path/to/TARGET.EXE target
```

The source is mounted read-only. The copy in the volume has its write bits removed. Staging again replaces the previous copy.
Reddington never supplies the target executable: use your own copy, and do not share it.

## 3. A host for a Borland project

The templates in `docs/templates/widget-workshop/` are a worked example for one project. In it the compiler is Borland C++ 4.5
from a CD image that lives on a private storage link. A host fetches it itself, once, with the
asset installer. The target executable is never fetched.

**The compiler.** Copy `docs/templates/widget-workshop/assets.json.template` to a file, replace `<PRIVATE_STORAGE_URL>` with the
storage link of `bcc4.5.iso`, and give the container the manifest and a token:

```sh
scripts/worker-x86/stage-compiler.sh /path/to/assets.json assets.json       # /data/assets.json in the volume
export REDDINGTON_COMPILER_ASSET=bcc4.5.iso                                  # the manifest entry that is the compiler
export REDDINGTON_ASSET_TOKEN="$(cat /path/outside/repo/storage-token)"      # the entry's token_env; sent only to that https host
```

At start the entrypoint (`docker/worker-x86/compiler.sh`) does this, and nothing else touches the network for the compiler:

1. If `/data/compiler` holds anything, it is used as it is.
2. Otherwise it runs `reddington-assets install -manifest /data/assets.json -dest /data/assets -only bcc4.5.iso`. The installer downloads
   the image with `Authorization: token ...` (only to the original https host; a redirect to another host does not carry it, and the
   token is never printed), checks the size (266217472) and SHA-256 (`38964eb9...6779`), stores it as downloaded, and unpacks only
   `BC45/BIN`, `BC45/INCLUDE` and `BC45/LIB` (strip 0) into `/data/assets/unpacked/bcc4.5.iso/`.
3. The worker and the gate get `--toolchain-dir /data/assets/unpacked/bcc4.5.iso/BC45`. That directory hashes to
   `e1c280dea8d2f4cf93757d776b80509a44b11c6223ca1bb1d709fdd1561e3d50` (`verify.HashDir`), the `compiler_dir_sha256` of the config.
   Use strip 0 and the full `BC45/...` prefixes: a strip would also take the `BIN` directory of the other programs on the disc.
4. With no compiler and no manifest the container stops at once, with an error that names both ways. It no longer warns and
   carries on.

Set `REDDINGTON_COMPILER_SUBDIR` if the compiler tree is not called `BC45`, and `REDDINGTON_ASSET_MANIFEST` to keep the manifest
elsewhere. **The manifest is the host's own.** It is read from `REDDINGTON_ASSET_MANIFEST` or `/data/assets.json` and never from the
project checkout: the manifest names the download link the storage token is sent to, so anyone who can edit the repository could
otherwise redirect the token. The project config can only name a bare manifest file (`assets.manifest`) and has no field that
pins its SHA-256, so the host's own copy is the trust anchor. Three further limits apply however the manifest got there: its
`token_env` must be a `REDDINGTON_ASSET_*` variable (so it can never name `REDDINGTON_SUBMISSION_KEY`, `HOME` or any other
secret), `reddington-assets` refuses a download URL that is not https or carries credentials, and the asset and subdirectory
names must be single plain path components.

**The target.** The executable is never in the image and never downloaded. You copy your own file there, once, out of band:

```sh
scripts/worker-x86/stage-compiler.sh /path/to/TARGET.EXE target             # /data/target
```

The worker hashes `/data/target` before it scores anything and refuses a file whose SHA-256 is not in the config's `[target]`
list (`internal/worker/funcbytes.go`, `checkTarget`: "the target executable has SHA-256 ..., which is not in the config's
[target] sha256 list"); the trusted verifier checks the same list again on its own copy.

**The config.** `docs/templates/widget-workshop/config.toml.template` is the example's project config for this host. Replace its two
placeholders (`<SERVER_URL>` and `<BASE_COMMIT>`) on the host and put the result in the volume. The config names the two lists
and the symbol map and pins none of them: the coordinator serves their SHA-256 in its signed manifest. It is **not** committed to
the public project repository, because the server URL is an internal host name:

```sh
scripts/worker-x86/stage-compiler.sh /path/to/config.toml config.toml        # /data/config.toml
```

**Which commit.** The one the coordinator serves (`docker/worker-x86/checkout.sh`). The container clones the project repository
once, then before every cycle runs `reddington-worker manifest`, which fetches the coordinator's signed manifest and verifies its
signature (with the config's `[server] public_key` when the config declares one) before it prints the base commit and the SHA-256
of each list. The container moves the tree to that base, fetching the one commit when the tree is not at it, and compares every
list the config names (`.reddington/functions.toml`, `.reddington/open.toml`, the symbol map) with the digest served for it. A
list that differs, is missing, or has no served digest stops the container with status 64 and an error that names the file,
both digests and the base; nothing falls back to a digest in the config, which holds none. A landing moves the base, and the
next cycle follows it with no restart. A coordinator that cannot be reached skips the cycle (status 1) and leaves the tree where
it is. The config's `project.base_commit` is not read for this; the config check still requires one, so `<BASE_COMMIT>` is any
full commit of the repository. `REDDINGTON_PROJECT_REF`, which once named the commit, is refused at start.

The entrypoint (`docker/worker-x86/config.sh`) reads the project config from, in order: `REDDINGTON_CONFIG` (it must exist),
`/data/config.toml`, and only then `.reddington/config.toml` of the checkout. With none of the three it stops with an error that
names all of them. The operator registers the hash of the filled file with the coordinator (`reddington-config-check
/path/to/config.toml` prints it). The config declares `seeds`, `flags` and `author`, one shard, runner `wine`. Two tests keep both
templates valid.

**Running at low priority.** The entrypoint re-runs itself under `nice -n 19` (`REDDINGTON_NICE`, 0 to 19; 0 turns it off). The
container is capped by `run.sh` (16 cores, cpu-shares 2).

### A host for a Visual C++ project

SWAT 2, SimAnt's 32-bit launcher and True Love have one template each: `docs/templates/swat2/`, `docs/templates/simant/` and
`docs/templates/true-love/`. They are separate files and not one shared template because every value that differs is a
pinned one (the target name and hash, the compiler profile, the compiler tree hash, the extra gate arguments), and the config hash
covers all of them; a shared file would need a placeholder for each, and the hashes are the part a reader should see.

| template | target | compiler profile | extra gate arguments |
|---|---|---|---|
| `swat2` | `SWAT.EXE` | `msvc-5.0-sp3` | `--symbols-from-names --include-dir include` |
| `simant` | `SIMANT.EXE` | `msvc-5.0-sp3` | `--symbols-from-names` |
| `true-love` | `T_LOVE95.EXE` | `msvc-6.0-8168` | `--symbols-from-names` |

They differ from the Borland template in three ways. There is no asset manifest: the Visual C++ trees are not downloaded by the
image, the host stages them by hand into `/data/compiler` (`scripts/worker-x86/stage-compiler.sh /path/to/tree compiler`), and the
config pins the tree by `compiler_dir_sha256`, the `verify.HashDir` of what the worker gets. The gate takes symbols from the
function names (`--symbols-from-names`). The `swat2` template also names a symbol map, `.reddington/symbols.toml` (it holds one
name for now, `___CxxFrameHandler`); the `simant` and `true-love` templates have no symbol map. And the gate is given the
compiler profile (`--compiler`), which also fixes the object format.

Two placeholders remain in each: `<SERVER_URL>` and `<BASE_COMMIT>`. The lists are named, not pinned: the coordinator serves
their SHA-256 in its signed manifest. The open list is written by
`reddington-x86gate open --table tables/functions.csv --matched .reddington/functions.toml` (section "The open list" of
`docs/X86.md`). A filled file is checked with `reddington-config-check`, which prints the project id and the hash to register.
The compiler hashes depend on the exact tree: the Visual C++ 5.0 SP3 tree (`bin`, `include`, `lib`) is
`11afc520c3fbe46a3d18be9084e445142af7410d2e54b7079ca2962dca4ce4d5` and the Visual C++ 6.0 tree (`BIN`, `INCLUDE`, `LIB`) is
`ac402d33ff4ba0867afa25f3ba00a57cb4a667e6648c0db559589e32b514b26a`; a host whose tree hashes differently must change the value and
register the new config hash. SimAnt's target hash is the first entry of the `sha256` list of the project's scaffold record, where
the target's hash comes first; the other two entries are the project's other game files.

## 4. Settings

Required (the container stops with a clear error if one is missing):

| Variable | Meaning |
|---|---|
| `REDDINGTON_SERVER_URL` | coordinator URL, `https://...`; a plain `http://...` coordinator on a private network needs `REDDINGTON_ALLOW_HTTP=true` as well (the worker checks that the host is a loopback, private or link-local address, or a one-label name) |
| `REDDINGTON_PROJECT_REPO` | the public project repository, `https://...` |
| `REDDINGTON_CONTRIBUTOR_ID` | your public contributor id |
| `REDDINGTON_SUBMISSION_KEY` | base64 Ed25519 seed. Or set `REDDINGTON_SUBMISSION_KEY_FILE` to a file that holds it. |

The container has no OS keychain, so the key is read from the environment, which `internal/worker/keys.go` already supports.
Do not put the key in a file in the repository or in a `.env` that is committed. Prefer `REDDINGTON_SUBMISSION_KEY_FILE` with a
Docker secret or a file outside the repository.

Optional: `REDDINGTON_PROJECT_ID`, `REDDINGTON_LOOP_SLEEP` (seconds between worker runs,
default 60; `0` runs once and exits), `REDDINGTON_NICE` (default 19), and the compiler settings `REDDINGTON_ASSET_MANIFEST`,
`REDDINGTON_COMPILER_ASSET`, `REDDINGTON_COMPILER_SUBDIR` and `REDDINGTON_ASSET_TOKEN`, and `REDDINGTON_CONFIG` (section 3).

**Open functions.** A project whose config names an open list (`work.open`) runs in function mode. Each cycle the container asks the
coordinator `GET /bands` (is there open work at all), then walks `.reddington/open.toml` in the checkout from where the last cycle
stopped (the position is kept in `/data/open-cursor`). For each function the coordinator still offers (`GET /packet` answers 200;
a function the trusted verifier confirmed answers 404) it runs `reddington-worker --function NAME --target /data/target
--functions .reddington/open.toml --open --generator G`, which claims a lease, generates candidates, scores them with the pinned
gate command and submits the signed rows. This mode needs `REDDINGTON_PROJECT_ID` (the id the coordinator registered the project
under, which can differ from the id in the config), the target staged as `/data/target`, and the compiler as `/data/compiler`.
Extra settings: `REDDINGTON_GENERATOR` (`flags` by default, or `seeds`, which writes the readers' source for an open function's code and needs no agent, or `permute`, which tries every single rewrite of a function's source; the solve kinds are refused for an x86 project, and the `author` generator needs an agent) and
`REDDINGTON_FUNCTION_BATCH` (most functions per cycle, default 20) and `REDDINGTON_OPEN_ORDER` (`largest` walks the open list as it is
written, largest gap first; `smallest` walks it smallest gap first, equal gaps by name; the default is `smallest` when
`REDDINGTON_GENERATOR` is `seeds`, because the readers take small functions and the largest are where they never match, and
`largest` otherwise; each order keeps its own cursor file in the volume). An entry of the open list marked `lease = "with-parent"` is matched with its parent function and is never taken alone, in either
order; it stays in the list and in every count. A function the generator has no candidate for claims no
lease and submits nothing: the worker generates first and its line says why, for example `no candidates for this function, no
lease claimed (no reader takes it: a second call)`. `reddington-x86gate` is on the image's `PATH`
(`/usr/local/bin`, built by the Dockerfile from `cmd/reddington-x86gate`). The loop has a stub-based test:
`sh docker/worker-x86/test-open-loop.sh`. The entrypoint's own loop (`loop.sh`) stops on a cycle that ends with status 64, a wrong setting or a pinned file that is missing or changed, instead of sleeping and repeating it; `sh docker/worker-x86/test-loop.sh`.

Planned, not built: the walk that `open-loop.sh` does moves into the client, in Go, driven by the server, and `open-loop.sh`
retires when that lands. Until then it stays as it is. See [the client](client.md#planned-one-client-binary-not-built) and
[the server](server.md#planned-server-management-not-built).

Resource caps, with defaults:

| Variable | Default | Meaning |
|---|---|---|
| `X86_WORKER_CPUS` | 16 | the most cores the container can use |
| `X86_WORKER_CPU_SHARES` | 2 | weight when cores are contended; 2 is the lowest Docker accepts |
| `X86_WORKER_MEMORY` | 16g | memory limit (swap is set to the same value, so no extra swap) |
| `X86_WORKER_PIDS` | 2048 | most processes |
| `X86_WORKER_TMP_SIZE` | 4g | size of the in-memory `/tmp` |
| `X86_WORKER_IMAGE` | `registry.example.com/reddington/reddington-worker-x86:latest` | image name |
| `X86_WORKER_VOLUME` | `reddington-worker-x86-data` | volume name |

## 5. Run

With compose:

```sh
export REDDINGTON_SERVER_URL=https://coordinator.example
export REDDINGTON_PROJECT_REPO=https://example.org/project.git
export REDDINGTON_CONTRIBUTOR_ID=my-id
export REDDINGTON_SUBMISSION_KEY="$(cat /path/outside/repo/key)"
docker compose -f docker-compose.worker-x86.yml up -d --no-deps worker-x86
```

The compose file and `run.sh` copy the key from your shell into the container; the value is not written to any file or put on a
command line. `REDDINGTON_SUBMISSION_KEY_FILE` is for a key mounted as a file (a Docker secret); mount it yourself with an extra
argument to `run.sh`, for example `-v /path/key:/run/secrets/key:ro -e REDDINGTON_SUBMISSION_KEY_FILE=/run/secrets/key`.

With plain `docker run`:

```sh
scripts/worker-x86/run.sh
```

`run.sh` prints the caps it applied, for example
`run: applying caps: cpus=16 cpu-shares=2 memory=16g memory-swap=16g pids-limit=2048 read-only-rootfs=yes tmpfs=/tmp:size=4g volume=reddington-worker-x86-data:/data`.

Both forms name the container `reddington-worker-x86`. Docker refuses a core cap above the number of cores on the host, so lower
`X86_WORKER_CPUS` on a small machine. The healthcheck only proves that the entrypoint loop is alive, not that work is flowing:
read `docker logs` for that.

Both forms apply: a read-only root filesystem, an in-memory `/tmp`, all Linux capabilities dropped, `no-new-privileges`, an init
process (tini), a healthcheck, `restart: unless-stopped`, and no host mounts.

### Contributor keys

When the coordinator's project sets `require_contributor_keys`, the container needs a contributor key and the operator's one-time
approval. The entrypoint checks this before the loop: if the key file (`REDDINGTON_CONTRIBUTOR_KEY_FILE`, default
`/data/contributor.key`) has no approved identity it exits with status 64 and says what to run. Make it once, with the same data
volume mounted:

```sh
docker run --rm --user 10001:10001 -v reddington-data:/data --entrypoint reddington-worker <image> connect \
  --server https://coordinator.example --project <registered project id> --label <this host>
```

Run it as the user the container runs as (`worker`, uid and gid 10001, which is the image's default user and what
`--user 10001:10001` makes explicit). A `connect` run as root leaves a file of mode 0600 owned by root that the loop cannot read;
the worker then fails with "permission denied; is the file owned by the user this process runs as?". Fix it with
`chown 10001:10001 <volume>/contributor.key`.

It prints a code and the key fingerprint. The server's operator runs `reddington-server approve <code>`, compares the
fingerprint and types yes; the command then stores the server-assigned id next to the key and exits. The seed is never printed,
never passed on a command line and never written outside that file (mode 0600).

With the key in place the container needs neither `REDDINGTON_SUBMISSION_KEY` nor `REDDINGTON_CONTRIBUTOR_ID`: the server assigns
the id, and if a project key is set in the environment of a keyed start the entrypoint removes it. A project that does not set the
flag needs none of this and still needs both variables.

## 6. Running on a shared CI host

The defaults are meant for a host that others also use: the container may use up to 16 cores, but with the lowest share weight
(2, against Docker's default of 1024) it only gets cores that other jobs are not using. A cap (`--cpus`) limits the container
even when the host is idle; the share weight decides who wins when the host is busy. Use both.

Before you start, and while it runs, check that the host is really idle. Do not use `ps %CPU` or the `top` summary since boot:
`ps` reports an average over the whole life of each process, and a long-running idle-looking process can hide a busy host. Read
`/proc/stat` over a window instead. This prints the number of busy cores over a 10 second window:

```sh
awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5+$6}' /proc/stat > /tmp/cpu.a
sleep 10
awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5+$6}' /proc/stat > /tmp/cpu.b
cores=$(nproc)
paste -d' ' /tmp/cpu.a /tmp/cpu.b | awk -v n="$cores" \
  '{dt=$3-$1; di=$4-$2; if (dt>0) printf "busy cores: %.1f of %d\n", (dt-di)/dt*n, n}'
rm -f /tmp/cpu.a /tmp/cpu.b
```

The fields are the cumulative `cpu` line in jiffies: user, nice, system, idle, iowait, irq, softirq. Busy time is total minus
idle and iowait; the share of the window times the core count gives busy cores. Pick the cap so that
`busy cores + cap` leaves room for the host's own jobs, and set `X86_WORKER_CPUS` to that. Repeat the check during the run; a
load that arrives later is handled by the share weight, but you may want to lower the cap too.

Also check memory (`free -m`, the "available" column) against `X86_WORKER_MEMORY`.

## 7. Check, stop and remove

```sh
docker ps --filter name=reddington-worker-x86          # shows (healthy) once the first check passes
docker logs --tail 50 reddington-worker-x86
docker stats --no-stream reddington-worker-x86         # CPU and memory in use
```

Stop and remove the container, keeping the volume (compiler, target, checkout, prefix):

```sh
docker compose -f docker-compose.worker-x86.yml down
# or, for a container started with run.sh:
docker stop reddington-worker-x86 && docker rm reddington-worker-x86
```

Remove everything, including the volume and so the staged compiler and target copy:

```sh
docker compose -f docker-compose.worker-x86.yml down --volumes
docker volume rm reddington-worker-x86-data     # if it still exists
docker image rm reddington-worker-x86:latest
```

## What never goes in the image or the repository

The compiler, the target executable, game data, the submission key, and any `.env` that holds a key. The `Dockerfile` has a
`Dockerfile.dockerignore` that keeps `.git`, executables and key files out of the build context.

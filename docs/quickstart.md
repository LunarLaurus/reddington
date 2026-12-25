# Reddington contributor quickstart

Reddington lets you donate spare CPU and memory to a decompilation project.
You run one small Go program on your own machine. It never needs an AI model,
never uploads your ROM, and does not ask for a password.

## What you need

- A computer running Windows or Linux. macOS is planned and unverified: the client cross-builds for it, but the
  planned window and the planned native compilers have not been checked there.
- About 50 MB of free disk space for the client and its downloaded tools.
- Your own legally obtained copy of the game ROM for the project you are
  joining. Reddington checks the file's hash locally; it never copies or
  uploads the ROM.
- An internet connection for the **thin launcher**. If you have no network,
  use the **full bundle** instead (see below).

## Step 1 - Get the client

No release pipeline builds these zips today. Gitea CI publishes the two Docker images and a release with notes only, so a
zip is not available to download yet. Until it is, build the client from source with `make package` (Go is required), which
produces the two zips below on your own machine. Planned, not built: CI would cross-compile Windows and Linux zips on each
tag and attach them to the public GitHub release (see "Planned: one client binary" in `docs/client.md`). The planned zips
are for Windows and Linux.

The two builds are:

| Build | Size | Network needed | When to use |
|---|---|---|---|
| **Thin launcher** (`reddington-thin-*.zip`) | small | yes, on first run | Normal case |
| **Full bundle** (`reddington-full-*.zip`) | larger | no | Air-gapped or slow connection |

Extract the zip anywhere you like. Inside you will find:

- `reddington` (or `reddington.exe` on Windows) - the client.
- `README.txt` - short reminder of the steps.
- `QUICKSTART.md` - this file.
- `assets/` - only in the full bundle.

Put the folder somewhere permanent, for example `C:\Tools\reddington` on
Windows or `~/reddington` on Linux/macOS. Reddington stores its own state in
your OS user-data folder, never next to the binary.

## Step 2 - Find a project

A project is just a decompilation repository that contains a
`.reddington/config.toml` file. Ask the project's author for its URL. You will
also need the server URL and signing key from that project's config.

## Step 3 - First run (thin launcher)

Open a terminal in the extracted folder and run:

Windows (PowerShell):

    .\reddington.exe --repo <repo url> --once --target C:\path\to\your\copy

Linux / macOS:

    ./reddington --repo <repo url> --once --target /path/to/your/copy

The target is the file the project matches against, a ROM or an executable;
use your own copy. The first run does four things and then exits:

1. Downloads the project config and checks its signature.
2. Downloads the pinned compiler tools and verifies every byte.
3. Checks that your copy of the target matches one of the known-good hashes.
4. Prints `one-shot setup complete; status page not started`.

Expected output (names, sizes and hashes will differ):

    asset compiler: ready (... bytes)
    target <name>: verified locally (... bytes, sha256 0ac02e0...)
    one-shot setup complete; status page not started

If you see an error instead, read the message: a wrong target hash, a mismatched
server key or a bad network download are the common causes, and each is
reported by name.

## Step 4 - Full bundle (no network)

Extract the full bundle and run the same command with two extra flags that
point at the bundled assets:

    .\reddington.exe --repo <repo url> --once --target <your copy> ^
      --config <user data>\reddington\local.json

with `local.json` containing (use the bundle's own folder):

    {
      "assets_manifest": "C:/path/to/bundle/.reddington/assets.local.json",
      "assets_root":     "C:/path/to/bundle/assets"
    }

The full bundle ships a ready-made `assets.local.json` whose refs are relative
to `assets_root`, so no network call is made.

No network call is made in this mode.

## Step 5 - Trust the server (first time only)

On the very first run against a new server, Reddington prints the server's
Ed25519 public key and asks you to confirm it. Compare the printed key with
the one published by the project author. If they match, accept; Reddington
remembers the decision in your user-data folder and never asks again for that
server.

If they do not match, stop and contact the project author. A mismatch means
someone is impersonating the server.

## Step 6 - Run as a contributor

After the one-shot setup, start the client normally (without `--once`) so it
can claim shards and contribute:

    .\reddington.exe --repo <repo url> --target C:\path\to\your\copy

The client opens a status page at http://127.0.0.1:7070. It shows the
project, the server, the downloaded assets and a **Preview tidy-up** button.
The page is planned for removal: the client is to run from the CLI or a small native window instead, and to take over the
work loop, which is not built (see "Planned: one client binary" in `docs/client.md`).

## Step 7 - Tidy up (optional)

Downloaded assets live in your user-data folder. To reclaim space:

    .\reddington.exe --tidy            # preview: lists assets and bytes freed
    .\reddington.exe --tidy --confirm-tidy   # apply

Tidy-up removes only downloaded assets. Your settings, pins, logs, identity
and the ROM fingerprint are preserved. The status page offers the same
preview-then-confirm flow at `/tidy`.

## Where your files live

One OS-appropriate folder holds everything:

    Windows:  %AppData%\reddington\
    macOS:    ~/Library/Application Support/reddington/
    Linux:    $XDG_CONFIG_HOME/reddington/  (or ~/.config/reddington/)

Inside it:

    config/   your settings and trust decisions
    state/    leases, pins, local ledger
    assets/   downloaded, hash-pinned tools
    logs/     client and server logs

## What Reddington never does

- Never bundles, copies or uploads your ROM. Only its hash is recorded.
- Never writes a password, token or key into a config file, log, ledger or result row. A contributor key is kept in a
  private key file (owner-only: mode 0600, or on Windows a protected DACL for your account alone), or in the OS keychain
  only when you pass `--use-keyring`. A pull request token is read at
  run time from a file, a named environment variable or, with `--pr-use-keyring`, the OS keychain, and only when you opt in
  with `--real-pr`.
  (Planned, not built: the client will require a credential for the project's forge, such as a GitHub login or token, to
  raise pull requests from your own fork. It stays on your machine and is never sent to the Reddington server.)
- Never runs an AI model. The client is pure Go.
- Never mixes data between projects. Every cache, ledger and metric is tagged
  with the project id and config hash.

## Troubleshooting

- **"ROM hash mismatch"** - your dump differs from the project's known-good
  hash. Check that you have the right region (US vs EU) and version.
- **"mismatched signing key"** - the server's key changed. Verify the new key
  with the project author before accepting.
- **"asset size/sha256 mismatch"** - a download was truncated or tampered
  with. Re-run; the client retries and never overwrites a good copy.
- **No network / air-gapped machine** - use the full bundle and the offline
  flags in Step 4.

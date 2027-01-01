# Command line: arguments, help, updates

What every Reddington command does with its arguments, the one `reddington` binary and how it updates itself. The flags and their
environment variables are listed in [Settings](settings.md); `--version`, `--update`, `--update-from` and
`refresh --check` are on this page only.

## One binary

`reddington` holds everything a contributor runs. With flags it is the [client](client.md). Its subcommands are the
other tools:

| Subcommand | Also run as | What it is |
|---|---|---|
| `reddington assets` | `reddington-assets` | installs the pinned assets of a manifest |
| `reddington config-check` | `reddington-config-check` | checks a project's config |
| `reddington mcp` | `reddington-mcp` | the [MCP bridge](mcp.md) for agents |
| `reddington tools` | `reddington-tools` | the [project tools](TOOLS.md) |
| `reddington verifier` | `reddington-verifier` | the [verifier](VERIFIER.md) that gates pull requests, on the server host |
| `reddington worker` | `reddington-worker` | the contribution loop |
| `reddington x86gate` | `reddington-x86gate` | the [x86 gate](X86-GATE.md) and its tools |
| `reddington mipsgate` | `reddington-mipsgate` | the [MIPS gate](MIPS-GATE.md) |

A copy of the binary, or a link to it, under a name in the second column is that tool, with the same arguments
(`.exe` and capital letters do not matter). Any other file name, such as the name of a release download, is
`reddington`. `reddington-x86gate` must be on `PATH` under that name where a project's `verify_command` names it.

```sh
ln -s reddington reddington-x86gate
copy reddington.exe reddington-x86gate.exe
```

The server and the maintainer's programs (`reddington-server`, `reddington-release`, `reddington-landing`) are
separate, and are built from source. Each old name also still builds from its own folder under `cmd/`.

## Argument handling

Flags take one dash or two (`-target` and `--target`), with the value as the next argument or after `=`. A repeatable
flag is given once for each value. An argument a command does not know is refused and nothing is done.

The help guard is in `internal/cliargs`, copied from the bulkhead library with its flag helpers (`FlagValue`, `HasFlag`,
`Positionals`, `CheckFlags`). Commands read their flags through `internal/settings`; only `--update` uses the helpers.

## Help

A help request never acts: nothing is read, written or contacted.

| You type | You get |
|---|---|
| `<program> help`, `<program> --help`, `<program> -h` | the program's usage |
| `<program> <command> --help`, `<program> help <command>` | that command's usage and its flags |

It exits 0 and prints to standard output. `--help` or `-h` anywhere in the arguments is a help request, even where a
value could stand. The bare word `help` counts only as the first argument, so `--function help` still checks the
function named `help`. A command's flag list is written from the flags the command itself declares.

This holds for `reddington` and each of its tools, and for `reddington-landing`, `reddington-release` and
`reddington-server`. `reddington help x86gate regress` and `reddington x86gate regress --help` print the same text.

## Updating

A release on the [GitHub releases](https://github.com/LunarLaurus/reddington/releases) page carries one binary for each
platform, `reddington-vX.Y.Z-<os>-<arch>`, for Windows amd64, Linux amd64 and macOS arm64.

```sh
reddington --version
reddington --update --check
reddington --update
reddington --update-from https://github.com/LunarLaurus/reddington
reddington --update-from https://github.com/LunarLaurus/reddington/releases/tag/v1.2.3
```

`--update` installs the newest stable release from `LunarLaurus/reddington`. `--update-from` takes a GitHub repository
URL or one release's URL. `--check` only says whether there is a newer release. A release that is not newer than the
running version is never installed, and a build from source (`dev`) does not update. The old names take these flags too
(`reddington-tools --update`).

Nothing is installed unless every step succeeds:

1. The release has the binary for this platform, its `.sha256`, the signed file `reddington-vX.Y.Z-release.json` and
   its `.sig`.
2. The signed file verifies with the release key built into the running binary (the one in
   `release/release-key.pub`) and names the version of the tag.
3. The download matches both the `.sha256` and the signed list.
4. The new binary runs `--version` and exits 0.

The file that ran is the one replaced, and the old one is kept beside it as `<name>.bak`. A symlink to it follows. A
copy or a hard link under another of the names, beside it, is replaced too, its old file kept as `<name>.bak`, so no
old gate stays behind. A `reddington-x86gate` elsewhere on `PATH` that is another file is named with a warning, by
`--update` and `--version`; it is not touched.

### Which gate runs

- `reddington x86gate` is always the gate of the binary you run.
- `reddington worker` (and `mcp`) run their own gate where a verify command says `reddington-x86gate`, whatever `PATH`
  holds. A verify command that gives the gate with a folder (`/opt/gate/reddington-x86gate`) runs that file.
- A person or a script that types `reddington-x86gate` gets the first one on `PATH`. The project's own scripts under
  `tools/` run no gate.

A fork's releases are signed by another key, so `--update-from` refuses them. After a key change, an older binary
refuses new releases: download one by hand and verify it as
[Release signing](release-signing.md#verifying-a-reddington-download) says.

Releases v0.99.0 and earlier carry no `reddington` binary. Their assets are `reddington-tools-*` only, and that program
cannot update itself, so download a newer release by hand once.

## Refreshing a project after an update

A scaffolded project holds files that belong to the template: the skill under `.claude/skills/reddington/`, the git
hooks, the two workflows, the site and the four scripts under `tools/`. The first time a new release runs the client or
a project tool (`reddington tools`, `reddington-tools`) inside such a project, it writes those files again from the
values in `.reddington/scaffold.toml`.

- It writes a file only while the file is as Reddington wrote it. The scaffold records each file's SHA-256 in
  `.reddington/written.sha256` (line ends taken as LF). Commit that file.
- A file a person changed or removed is kept, and named in the report. So is a symlink.
- The progress page works only as a whole: the files under `site/`. When one of them is kept, the others are left as
  they are too, and the report names the file that holds them back.
- A script an earlier template wrote (`tools/function_list.py`, `tools/progress.py`, `tools/public_check.py`,
  `tools/publish_pages.py` and each program's `tools/progress.py`) is removed while it is as Reddington wrote it:
  `reddington tools` does its work. It stays while a workflow, a hook or a file in `tools/` that stays still names it,
  and a script a person edited also keeps the workflow or hook that ran it.
- A project scaffolded before the hashes were recorded needs no step of its own. A file that equals what an earlier
  template would have written for this project is taken as Reddington's and written again, and the record is made. A
  file that matches no version is kept, and a missing file stays missing.
  `reddington x86gate scaffold --refresh DIR` overwrites every template file, edited or not.
- Each file written or kept is named on standard error. The command then runs as usual.
- It runs once for each version and project. The record is `refreshed.json` in the user's state folder.
- It does not run in a source build, in CI (`CI` set), in a git hook, or with `REDDINGTON_SKIP_REFRESH=1`.
- The x86 gate, the worker and the MCP bridge never start it: a program reads what they print, or a gate runs in the
  checkout.

```sh
reddington refresh --check      # report only; exit 1 when a file would change
reddington refresh path/to/project
```

Reddington registers no MCP server with any agent, so no agent setting is rewritten. An agent that starts
`reddington-mcp` or `reddington mcp` runs the updated code from its next start.

## For a later client, server or local build

Each tool is one package under `internal/cli/` and one registration file, `cmd/reddington/tool_<name>.go`. A
`//go:build` line on a registration file takes its tool out of a build. No such tags exist yet, and some client code
still imports types from `internal/server`.

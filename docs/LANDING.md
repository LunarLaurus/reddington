# Landing fleet matches

`reddington-landing` puts functions that Reddington itself proved `SAME` with no masked byte onto a decomp project's main
branch. It has no listening port. One run is one project and one batch. It decides nothing about whether a function matches:
its input was proved by the gate already.

`reddington-landing --help` prints the flags and does nothing else (see [Command line](CLI.md)).

## What goes in

The output folder of `reddington-x86gate rounds` (see [x86 projects](X86.md)) and the tag of the Reddington release whose gate
proved it:

```sh
reddington-landing --batch <rounds output> --release-tag v1.2.3 [--real] [settings...]
```

The folder is read as data, not trusted:

- `accepted.csv` must have the columns `address,size,kind,form,flags,file`, and every `file` must be a bare name ending in
  `.cpp` or `.c`.
- Every source under `accepted/` must be a regular file under 4 MiB, free of the forbidden forms the gate refuses (inline
  assembly, `.byte`, based pointers and the rest), and begin with a `// 0xADDRESS MATCH flags=... size=N` header whose address,
  size and flags agree with its row.
- A source that holds several functions (a row marked `(with it)`) is one unit. It is capped, landed and bisected whole.
- An `accepted-symbols.toml` is read as a symbol map (`[[symbol]]` with `name` and `address`). It does not refuse the batch by
  itself. After the sync, landing compares each entry with the project's symbol map on the base branch (`--symbols-file`,
  default `.reddington/symbols.toml`). An entry the map holds at the same address needs nothing. The batch is refused, with
  each name listed, only for a name the map lacks or holds at another address: landing does not edit the map, so those
  symbols must land with the map first. A project with no map file holds no symbol. `rounds` leaves out of
  `accepted-symbols.toml` the names its own `--symbols` map already holds.
- The release tag is required. `accepted.csv` does not carry it.

## What one run does

1. Clones or fetches the project's repository into its own working directory and resets it to the base branch. The directory
   must be absent, empty or a clone an earlier run made (it carries a marker in `.git`). Any other directory is refused and not
   touched.
2. Plans the run: units in address order, at most 25 functions (`--limit`). A unit whose file or addresses the base already
   holds is skipped, so a rerun after a merge lands nothing. A unit that does not fit in what is left waits for a later run. A
   unit larger than the cap on its own is skipped, because no run could take it. A real run also reads the coordinator's public
   `GET /ledger` for the project and config hash, and skips a unit with a function the ledger holds as refused, with the
   reason in the report's `skipped` list; `--retry-refused` plans those units again. A dry run asks no one and plans them.
3. Runs the project's own check on the base alone. If it is red there, the run stops and refuses nothing.
4. Writes the sources, runs the write commands (default `reddington-tools function-list --write`), reconciles
   `STATUS.md` (below), commits as the bot, then runs the check commands. A unit that turns the check red is found by
   bisecting the plan in address order and left out; every function in it is recorded as refused.
5. Without `--real` it stops here. The report says what would land. Nothing outside the working directory changed.
6. With `--real`: first pins the coordinator's key from the project's config on the base branch (`[server] public_key`; none is a
   refusal), reads the project's pull request labels from the coordinator's manifest under that pin (a manifest signed by any
   other key, or no label, is a refusal) and asks the forge whether the repository defines each (see Labels, below); a
   missing one stops the run, named, before anything is pushed. Then pushes one branch (never forced, and a branch that
   exists already stops the run), opens the pull request through prbot's creator, puts the labels on it, and waits for the
   forge's required check on the head commit. A forge that refuses the labels stops the run before the merge; the pull
   request stays open.
7. When the check is green it merges with a merge commit, tied to the checked head commit.
   After the merge, a real run finds the merge commit on the base branch (the commit whose second parent is the checked head)
   and reports it to the coordinator with `POST /base`, signed with the verifier key (see [Server](server.md#the-base-commit-and-the-lists)).
   The coordinator moves the project's base commit to it after its own checks, which include that the lists at the commit are
   present and parse; the config pins no list, so a landing changes nothing in it. If that report fails, the run exits with an
   error that says the pull request is merged but the base was not moved, and the report holds `merge_commit` and `base_error`.
   Nothing is lost: the coordinator moves the base to any descendant of its current base, so the next landing's report carries
   the missed one with it.
8. When the check is red it bisects on the forge: each trial is a new commit on the same branch with the tree set to the base
   plus the trial's units, pushed, and waited for. The history only grows. The units that fail alone are left out and recorded
   as refused, the branch ends on a commit that holds exactly the passing units, and the pull request is merged at that head
   with a title that says how many functions it holds. If the check is not green on the base, or no unit passes, nothing is
   refused and the pull request stays open.

## Requirement: merge commits

The project's repository must allow merge commits. `reddington-landing` merges with `merge_method: merge`, and the
coordinator's base commit moves only when the base branch holds a commit whose second parent is the pull request's checked
head. A squash merge or a rebase merge, by the forge or by a person who merges a landing pull request by hand, leaves no such
commit. The run then exits with "the base branch holds no merge commit of the pull request's head", and the coordinator's base
does not move until a later landing's merge commit, a descendant of the current base, is reported.

What an operator checks: on GitHub, the repository setting "Allow merge commits" (`allow_merge_commit`) is on, and no ruleset
requires linear history on the default branch. On Gitea, the repository's pull request settings allow the "Merge" style.

## STATUS.md

The project's `progress.py` only checks `STATUS.md`. When the numbers differ it prints the line to write
(`Write in STATUS.md: Matched functions: N, M bytes of at most D (P percent)`) and, for a project with tables, each table row
that is missing (`the table under Count needs this line: | ... |`). Landing runs the progress check (`--status-command`), applies
those instructions to the file and runs it again, up to three rounds. The `Matched functions` line is replaced where it stands;
a table row replaces the line whose first cell is the same. An instruction with no line to change is an error. A tool that
stays red with nothing to apply fails the unit.

## Trailing bytes

A function lands as `MATCH` at its own size, and its tail is never counted by that landing. The tail is the distance from the
function's size to its gap in the project's open list. Each landed function's tail is shown in the pull request as one of:

- `none`: no tail;
- `padding, N bytes`: every byte of the tail is a fill byte of the compiler family (`--family`), read from the program
  (`--target`);
- `open, N bytes`: any other tail, including one nobody could read. A tail is never called padding without the program's bytes.

This run only classifies and reports. It does not write a padding record, add a function start or change the open list.

## Refusals

A refusal is recorded in the coordinator's ledger by `POST /refused`, signed with the project's verifier key (see
[Server](server.md)). The reason is one public line, `landing check red: <tool>`, where the tool is the script that failed
(`progress.py`) or `the forge check`. It carries no path and no output of the tool. The coordinator is the only writer of its
ledger file, so a landing process asks it instead of appending. A coordinator that cannot be reached is reported, and the
functions stay out of the pull request.

A refusal is also read back. The next real run of the same batch fetches `GET /ledger?project=...&hash=...` (no signature, read
only), takes the function of every `refused` event, and leaves any unit holding one out of the plan, so a refused unit neither
takes a cap slot nor repeats the forge bisect. A ledger that cannot be read stops the run before any effect. The match is by
function name, whatever the reason. After the cause is fixed, `--retry-refused` (a flag only, never a variable) plans the
refused units again; the ledger keeps the old event.

## Settings

Every deployment value is a flag, an environment variable or a file key; see [Settings](settings.md#reddington-landing). The
required ones are the project, its repository on the forge, its clone URL, the working directory, the credited public login,
name and no-reply address, and the bot's commit name and address. A real run also needs the forge's API URL, a place for the
token, the coordinator's URL, the registration's config hash and the verifier seed file.

The project's tools are settings too, because projects differ. The defaults are the scaffold's:

| Setting | Default |
|---|---|
| `--write-command` | `reddington-tools function-list --write` |
| `--status-command` | `reddington-tools progress --status STATUS.md` |
| `--check-command` | `reddington-tools public-check --history`, `reddington-tools progress --status STATUS.md`, `reddington-tools function-list --check` |

The defaults are the tools of [reddington-tools](TOOLS.md), which replace the Python scripts a project used to carry in `tools/`.
Landing looks for `reddington-tools` first beside its own program, then on `PATH`, and runs it like any other tool: a child
process in the clean environment, in the working copy, so the forge token never reaches it. The tools read the project's constants
from `.reddington/scaffold.toml` (a project without one gives them as flags, for example Widget Workshop's
`--write-command "reddington-tools function-list --write --prefix ww --symbol multi"`). A project that still carries its own
scripts keeps them by naming them in these settings.

Repeat `--write-command` and `--check-command` for a project that has more steps, in the order its check workflow runs them (the
open list is one). Commands are split on white space and run without a shell.

## Labels

A fleet pull request carries a version label (`patch`, `minor` or `major`) and a `type/*` label. Landing has no flag, variable
or default for them: they are the project's own, declared in its config as `[landing] pr_labels = ["minor", "type/feature"]`
(see [config schema](config-schema.md#landing)), and so part of the config hash. The coordinator reads them from the project's
`config_path` and serves them in the signed manifest; a real run fetches the manifest for its `--project` and `--config-hash`
and takes the labels from it. A project that declares none is refused before anything is pushed. The labels are applied right
after the pull request is opened, so none is ever merged without them.

- GitHub: `GET /repos/{owner}/{repo}/labels` to check, then `POST /repos/{owner}/{repo}/issues/{number}/labels` with the names.
  The check comes first so that a name the repository does not define is never sent; names are matched without regard to case
  and sent as the repository spells them.
- Gitea: labels are applied by id. The names are looked up in the repository's labels and then, when the owner is an
  organization, in `GET /orgs/{org}/labels`; a repository label hides an organization label of the same name. The ids go to
  `POST /repos/{owner}/{repo}/issues/{index}/labels`.

The bot's token therefore needs to read the repository's labels and, on Gitea, the organization's, and to label pull requests.
A label that neither the repository nor its organization defines stops a real run before the push, with the name in the error.
A dry run needs no labels and asks the coordinator and the forge nothing.

**The coordinator's key is pinned.** A manifest carries the key it is signed with, so on its own it proves nothing about who
answered. A real run therefore takes the key from the project's own config, `.reddington/config.toml` in the working copy it
just synced to the base branch (`[server] public_key`, base64 of an Ed25519 key), and accepts a manifest only when that key
signed it; any other signer is refused before the signature is even checked. A config that declares no `public_key`, or no
config on the base branch, stops a real run before anything is pushed. The key therefore comes from the repository the
landings go into, not from `--server-url`: whoever can answer at that address cannot name the labels. (Changing the pin is a
change to the base branch.)

## Credentials

The forge token is never a setting: `--token-file` (mode 600) or `--token-env` names where it lives. It goes to the forge in an
`Authorization` header and to git through its environment, never through a command line, the remote URL or `.git/config`. The
project's tools and git's own children run in an environment with no name that looks like a credential. A remote URL that
carries a password is refused. No error, report, commit, pull request body or comment carries the token, a local path or a host
name.

## Exit status

`0` done (a run with nothing to land is done, and so is one that left functions out); `1` the run stopped (a red base, an
existing branch, a check that never reported, a merge the forge refused, a ledger that could not be reached); `2` bad
arguments. The report is printed as JSON on standard output in every case.

## Not built

The hot registration of a new generation, the merging of outside contributors' pull requests, and the server-side update
of the generated tables. Landing is for fleet matches only; pull requests are gated by the [verifier](VERIFIER.md).

## Running it

- One run at a time for each working directory. Two runs in one directory would reset each other's tree.
- A run that stops after the push leaves its branch on the remote, and the next run for the same batch stops at once with
  "the branch of this batch exists". Finish or delete that pull request and branch first.
- The tools' own output (a red check's last lines) goes to standard error, which is the operator's. It may hold paths, so it is
  never in the JSON report, a pull request, a comment or the ledger.

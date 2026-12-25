# reddington-tools

`reddington-tools` is the native form of the small tools a decompilation project used to carry as Python scripts. Each
subcommand keeps the output and the exit codes of the script it replaces, so a project's hooks and CI change only the
command line. Build it from a checkout with `go build ./cmd/reddington-tools`.

## public-check

`reddington-tools public-check [--staged | --history | --dir PATH] [--repo PATH]` refuses what must not reach a public
repository. It replaces `tools/public_check.py`.

| mode | what is checked |
|---|---|
| (none) | every tracked file, by its index content |
| `--staged` | the files changed in the index (the pre-commit hook) |
| `--history` | every blob and commit message on every ref; it then lists the names and addresses in the history |
| `--dir PATH` | a folder outside the repository, before importing it |

`--repo PATH` runs the git modes on another repository. The rules (`.public-check-local`, `target.json`,
`.reddington/scaffold.toml`) are those of the repository the command is run in.

It looks for game and compiler files (by type, by magic bytes, by the SHA-256 that `target.json` and
`.reddington/scaffold.toml` give), other binaries, disassembly or hex listings (ten lines or more), credentials, private IPv4
addresses and home folder paths. Add private patterns, one regular expression per line, to `.public-check-local`: git
ignores it, so the names in it stay private. A finding names the file, the rule and the line, never the matched text.

Exit 0: clean. Exit 1: findings. Exit 2: could not check, or checked nothing (`--staged` with nothing staged is clean).

Differences from the script, none of which changes a result on text that is valid UTF-8 and ASCII-only in its patterns:
patterns are Go regular expressions (no look-around, `\w` and `\s` are ASCII), so a `.public-check-local` line that Python
accepts and Go does not is reported and exits 2; `--dir` lists a folder's files before its sub-folders in name order; the
output uses `\n` on every system.

Checked against the script on True Love, SimAnt, SWAT 2 and Widget Workshop (every tracked file, then `--history`), and on a
fixture repository with every rule, a staged file, a commit message, `--dir` and the error cases: the same lines and the same
exit codes.

## function-list

`reddington-tools function-list (--write | --check | --sha256) [--src src] [--out .reddington/functions.toml] [--prefix tl]
[--symbol source|multi]` writes the public list of the matched functions from the `// 0xVA MATCH flags=... size=N` header
lines of the `.cpp` files under `src`: one `[[function]]` with its name, source, address, size, switches and symbol, in
address order, no bytes. It replaces `tools/function_list.py` and writes the same bytes, banner included: the banner still
names the script, because a coordinator pins the SHA-256 of the file. `--check` exits 1 when the list differs from what
the headers say (a Windows line end reads as a newline, as the script read it), and `--sha256` prints the hash.

- `--prefix` is the project's file prefix (`tl` of `tl_00401000.cpp`); without it the `prefix` of `.reddington/scaffold.toml`
  is used, and a project with neither (Widget Workshop has no record) gives it on the command line.
- A function that has a file of its own (`PREFIX_ADDRESS.cpp`) and also stands in a file that holds several functions is
  listed from the file of its own. A function in a file with several functions is named `FILE_ADDRESS`.
- `--symbol source` (the default, the scaffold's rule) names the symbol `fn_ADDRESS` only when the function's source file
  mentions it, because a class member keeps its own name there. `--symbol multi` is Widget Workshop's own rule: always,
  except for a function of a file with several functions whose source does not mention it.
- A MATCH header with no size or no flags is an error that names the file (exit 1).
- The list `.reddington/functions_simantw.toml` of SimAnt (`segment:offset` addresses of the `.c` sources) is not made by
  this command, as it was not by the script.

Checked against the script on True Love (427 functions), SimAnt (569), SWAT 2 (950) and Widget Workshop (1,149, with
`--prefix ww --symbol multi`): the list written is the same bytes as the script's and as the committed file, `--check`
agrees, and `--sha256` prints the same hash. A fixture tree with the three naming cases, a file with no header, a CRLF
file, a `.c` file and a malformed address gives the same bytes under both symbol rules, and the same errors.

# reddington-tools

`reddington-tools` is the native form of the small tools a decompilation project used to carry as Python scripts. Each
subcommand keeps the output and the exit codes of the script it replaces, so a project's hooks and CI change only the
command line. Build it from a checkout with `go build ./cmd/reddington-tools`, or download a release of `reddington`, which holds
these tools as `reddington tools` and updates itself with `--update`. [Command line](CLI.md) has help, updates and the refresh of a project's template files.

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

**Line ends.** A carriage return (a CR byte) in a text file is a finding: `FILE: carriage return in the text, line N (M lines
have one): line ends must be LF alone`. N is the line of the first CR and M how many CR bytes the file holds; no content is
printed. A file that the check takes for binary (a NUL in its first 8,192 bytes) is not text and is left to the binary rule.
The rule is for the files of the tree: the index, `--staged`, `--dir` and, with `--history`, the files of the commit that is
checked out (HEAD). `--history` does not apply it to old blobs, because a blob that was committed with CRLF cannot be
changed; a change that adds or keeps a CRLF file fails, and one that removes it passes. The scaffold's Python script has no
such rule.

Exit 0: clean. Exit 1: findings. Exit 2: could not check, or checked nothing (`--staged` with nothing staged is clean).

Differences from the script, none of which changes a result on text that is valid UTF-8 and ASCII-only in its patterns, apart
from the line-end rule above:
patterns are Go regular expressions (no look-around, `\w` and `\s` are ASCII), so a `.public-check-local` line that Python
accepts and Go does not is reported and exits 2; `--dir` lists a folder's files before its sub-folders in name order; the
output uses `\n` on every system.

Checked against the script on True Love, SimAnt, SWAT 2 and Widget Workshop (every tracked file, then `--history`), and on a
fixture repository with every rule, a staged file, a commit message, `--dir` and the error cases: the same lines and the same
exit codes.

## function-list

`reddington-tools function-list (--write | --check | --sha256) [--src src] [--out .reddington/functions.toml] [--prefix tl]
[--symbol source|multi]` writes the public list of the matched functions from the `// 0xVA MATCH flags=... size=N` header
lines of the `.c` and `.cpp` files under `src`: one `[[function]]` with its name, source, address, size, switches and symbol, in
address order, no bytes. It replaces `tools/function_list.py` and writes the same bytes, banner included: the banner still
names the script, because a coordinator pins the SHA-256 of the file. `--check` exits 1 when the list differs from what
the headers say (a Windows line end reads as a newline, as the script read it), and `--sha256` prints the hash.

- `--prefix` is the project's file prefix (`tl` of `tl_00401000.cpp`); without it the `prefix` of `.reddington/scaffold.toml`
  is used, and a project with neither (Widget Workshop has no record) gives it on the command line.
- A function that has a file of its own (`PREFIX_ADDRESS.c` or `.cpp`) and also stands in a file that holds several functions is
  listed from the file of its own. A function in a file with several functions is named `FILE_ADDRESS`, except the one the
  file is named for (`PREFIX_ADDRESS`), which keeps the file's name.
- A source is listed by its path from the repository root, so a second program's list is written with
  `--src OTHER/src --out OTHER/functions.toml`. A `--src` outside the repository is written as `src`. In a repository with
  versions, no flag is needed (see [Versions and several programs](#versions-and-several-programs)).
- A function with a [guessed name](X86-GATE.md#name-guessed-function-names) is listed with that name as its symbol, as
  its source no longer defines `fn_ADDRESS`. A `// SYMBOL:` line still wins. A marker with no definition directly under it
  is an error that names the file.
- A source that defines `SADDRESS::~SADDRESS(` for a class that declares `virtual ~SADDRESS(` names that destructor's
  symbol, `??1SADDRESS@@UAE@XZ`. A `// SYMBOL:` line still wins.
- `--symbol source` (the default, the scaffold's rule) names the symbol `fn_ADDRESS` only when the function's source file
  mentions it, because a class member keeps its own name there. `--symbol multi` is Widget Workshop's own rule: always,
  except for a function of a file with several functions whose source does not mention it.
- A MATCH header with no size or no flags is an error that names the file (exit 1).
- `--module FILE` writes the list of a 16-bit program instead, for example `--module SIMANTW.EXE` for
  `.reddington/functions_simantw.toml` (the default `--out` is `functions_` and the lower-case name without the extension).
  The program is an entry of `.reddington/modules.toml`: its `sources` pattern names the files (`src/simantw/*.c`) and its
  `compiler` goes into the banner, which still reads `# SIMANTW.EXE functions whose header says MATCH: segment:offset, size
  and switches only, no bytes.` and `# Checked by reddington-x86gate with --compiler msc-7.0 and --symbols orig/SIMANTW.SYM.`;
  `--compiler` and `--symbols-file` override the two values. The headers are `// 1:552a MATCH flags=... size=N` lines; an
  entry has `name` (the file name without its extension), `symbol` (an underscore and the name), `source` (the path from the
  project), `address` (as the header writes it), `size` and `flags`, and the entries are sorted by segment and then offset
  (both as numbers). A file with several `MATCH` lines names each function `FILE_SEGMENT_OFFSET` and leaves the symbol out.
  `--check`, `--sha256` and the errors are the same as above. The list of SimAnt was appended to by hand in the order the
  matches landed, so its committed order is not this one; writing it again reorders it once and changes nothing else.

Checked against the script on True Love (427 functions), SimAnt (569), SWAT 2 (950) and Widget Workshop (1,149, with
`--prefix ww --symbol multi`): the list written is the same bytes as the script's and as the committed file, `--check`
agrees, and `--sha256` prints the same hash. A fixture tree with the three naming cases, a file with no header, a CRLF
file, a `.c` file and a malformed address gives the same bytes under both symbol rules, and the same errors.

## verify-target

`reddington-tools verify-target EXE` says whether an executable is the one the project targets. It compares size,
SHA-256, image base and section count with `target.json` at the root of the repository, one `ok` or `FAIL` line each,
and ends with `TARGET OK`. Exit 0 only when all four agree; 1 when one differs or the file is not a 32-bit x86 PE
image (a 16-bit executable is NE); 2 when the arguments or `target.json` are unusable. It replaces
`tools/verify_target.py`.

## link-order

`reddington-tools link-order [--check] [--src src] [--out link.order]` writes `link.order`: every `.cpp` below the
source folder with the lowest address that a `// 0xVA MATCH` or `// 0xVA OPEN` header of it claims, in ascending order,
and the files with no header last, marked `# no address`. `--check` writes nothing and exits 1 when the file is out of
date. It replaces `tools/derive_link_order.py` and writes its bytes.

## next

The queue of functions to match is `tables/queue.csv`, beside `tables/functions.csv`. `claims/0xADDRESS.txt` records who
has taken a function; a claim takes the whole file the function is written in, because two people must not write one file.

- `reddington tools next check` fails when the queue names something that is no open game function.
- `reddington tools next list [N]` shows the first N items still to do (20).
- `reddington tools next claim ADDRESS NAME`, `stuck ADDRESS NAME NOTE` and `release ADDRESS` write and delete claims.

The project says where a function is written in `.reddington/queue.toml`:

```toml
dir = "game"            # the folder under src/ for a function of no area
[[area]]
dir = "gadgets"
from = "0x00440e20"     # up to, not including, `to`
to = "0x0045d354"
```

The work card and `--write` of `tools/next.py` are not part of this command yet.

## publish-pages

`reddington-tools publish-pages [--site site] [--remote URL_OR_PATH] [--branch gh-pages] [--message TEXT] [--repo PATH] [--push]`
publishes the static progress site to the `gh-pages` branch with plain git. It replaces `tools/publish_pages.py` and does the
same: only the contents of the site folder go out, plus an empty `.nojekyll`. Without `--push` nothing leaves the machine; the
tool says what it would publish (`would publish N changed file(s) to gh-pages (use --push to publish)`) and stops.

- A site that holds a game, compiler or archive file type (`.exe .dll .obj .lib .iso .zip .bin .img .cue .res .map .tds`), any
  file over 1 MiB or anything inside a `.git` folder is refused, with every refused file named, before anything is staged.
- The remote defaults to the `origin` of the source repository. The commit is made under the git identity of that repository
  (`user.name` and `user.email`); a repository without one is refused, so a public branch never carries another address.
- An existing branch is cloned and made to match the site (files that left the site are removed); a missing one is created as
  an orphan branch. A site that matches the branch gives `up to date: nothing to publish`.
- Exit 0: published, or nothing to publish. Exit 3: a refused file, a missing site folder or a git failure. Exit 2: bad arguments.

Checked against the script on True Love, SimAnt, SWAT 2 and Widget Workshop, each with two empty local bare repositories: the
dry-run line, the push line, the 5, 5, 5 and 4 files of the resulting `gh-pages` tree (identical object ids), the commit's author,
address and message, and the second run (`up to date`) are the same.

## progress

`reddington-tools progress [--src src] [--ghidra FILE] [--library-start HEX] [--library-end HEX] [--tables DIR] [--prefix tl]
[--main-line carve|union] [--queue FILE] [--status STATUS.md] [--json] [--output FILE] [--commit ID] [--generated TIME]` and
`progress --check` count the matched functions and bytes from the `// 0xVA MATCH flags=... size=N` header lines of the `.c` and `.cpp`
files under `src`, check STATUS.md against the counts, and write the public progress report. It replaces `tools/progress.py`
and gives the same figures, the same STATUS.md lines, the same `--json` and the same report. A C compiler and a C++ compiler can
give different bytes, so a project may need both: a function in a `.c` file counts like one in a `.cpp` file (the extension in any
case), in the main line, the parts, the history and the function list. A 16-bit program's `segment:offset` headers are not
`0x` addresses, so the main line does not read them; the `programs` of the report counts them through the `sources` of
`.reddington/modules.toml`, and a module file whose `sources` name the program's own files keeps the others out of the main line.

- `--check` is the command for CI: `PASS` or `FAIL` first, then the counts, the table of STATUS.md, `note:` lines and one
  `PROBLEM` line each. Exit 0 when every file is sound and STATUS.md agrees, 1 when not, 2 when no header line was found or an
  input could not be read.
- With `tables/functions.csv` (and `mfc_functions.csv`, `modules.csv`, `check_fail.csv`, `inline.csv`) the figures are by part:
  the program's own code, MFC, the run-time library and the import thunks, plus the inline functions the gate proves. Without
  it every file counts against the Ghidra list. `--ghidra FILE` names another list; the tables then do not apply.
- `--output FILE` writes the report (`schema`, `site`, the bands, the functions, the modules, the history of the branch, the
  documents and, with `.reddington/modules.toml`, `programs`), and writes nothing while there are problems. `--commit` and
  `--generated` pin the two values that change between runs.
- The publishing step takes no file over 1 MiB. A report over that first drops the empty ends of its function rows; still
  over, its function rows go to `progress-functions-N.json` beside it (named after the report), about a quarter of the
  limit each, in report order. `function_files` then names them, and each module has `rows`, `[file, first row, count]`,
  in place of `functions`; rows may run into the next file. The page of this version fetches them when a source file is
  opened or searched. A later, smaller report removes the files. A report under the limit is one file, as before.
- The project's constants come from `.reddington/scaffold.toml`: `prefix`, `code_end` (the first run-time library address),
  `runtime_label` and `[basis]`; `--prefix` and `--library-start` give them on the command line. Two optional keys carry what
  a hand-written script had in its code: `library_end` (the last library address; function starts after it are import thunks;
  default: `code_end`) and `main_line` (`carve`, the scaffold's way: functions the tables name as run-time library or import
  thunk are taken out of the main line; `union`: the line walks the function starts of Ghidra and the tables together).

With `tables/functions.csv` the headline is the program's own part of the code map, in both figures: the functions the
tables mark as the program's, the sum of their sizes, and the matches among them from every source. Where the tables
list the check's failures (`check_fail.csv`), only the matches the check passes and the gate's inline proofs count. The basis stays the one the
project records for the main line. Run-time library, import thunk and class library rows count only in their own parts, and the space between
functions counts nowhere. `main_line` does not change these figures.

### Versions and several programs

A record with `[[version]]` entries gives every program of every version a folder of its own:

```
targets/4.0/c1/{src/, ghidra_functions.txt, tables/, functions.toml, open.toml, queue.toml}
targets/4.0/modules.toml      one for each version
shared/<prefix>/              a program whose bytes are the same in several versions
include/                      shared headers, with shared_include = "include"
```

```toml
shared_include = "include"   # optional; "include" is the only name
sha256 = ["..."]             # every program file, which public-check reads

[[version]]
name = "4.0"                 # folder and page name
title = "Version 4.0"

[[version.file]]
prefix = "c1"                # folder, page name and source prefix; unique within the version
title = "C1.DLL"
exe = "C1.DLL"
compiler = "msc-7.0"
flags = "/O2"
code_end = "0x41A000"
sha256 = "..."

[[shared]]                    # only for a program that several versions ship byte for byte
prefix = "c2"
sha256 = "..."
versions = ["4.0", "4.1"]
```

`name` and `prefix` are letters, digits, dot, hyphen and underscore, not starting with a dot. Each version that ships a
shared program lists it in its own `[[version.file]]`, with the same exe, compiler, flags and ends.

- `--output` writes `progress.json` (the totals and every version), `targets/<version>/progress.json` and
  `targets/<version>/<prefix>/progress.json`. The page shows them at `/`, `?version=4.0` and `?version=4.0&target=c1`.
  Folders of a removed version or program are removed.
- A program's page has every section. The landing and version pages have the same, over their programs: the states (a row
  for each program and their sum), the parts, the next source files, the sizes, the switches and the curve are added up
  from the programs' reports (`units`, `history`, `bands`, ... in their `progress.json`), and each program also has its own
  bar, curve and map, since a map of one program's code says nothing of another's. A page made by an older `site/` shows
  the totals and tables only; `reddington tools progress` needs the matching `site/`, which `scaffold --refresh` writes.
- The curve comes from the commit times of the repository that holds the sources. Sources that arrive in a repository in
  one commit, or in commits that carry one time, start as a single point and have no curve until a later commit.
- A version adds up the programs it ships; the totals count each distinct program once. A module of kind `binary` (`game` in files from before the rename) with no
  folder yet adds its `code_bytes` to the byte totals and nothing to the function totals; the page lists it as not started.
- With more than one program, `--status` asks for the `Matched functions:` line of the totals and a table of each version,
  and prints the lines that are missing. With one it asks for what it always did.
- `old_src` of a file is where its sources lay before, so that the page's history carries on.
- `function-list` with no `--src` and `--out` handles every program's own list.
- `claims/`, `config/` and `link.order` are a program's own, in its folder; `link-order` writes there. `--migrate` moves
  those in a program's `programs/PREFIX/` folder, and those at the top when the repository has one program; at the top
  with several programs it names them for a person to place.
- `lint`, `tables`, `symbols`, `next` and `link-order` act on one program: the one whose folder they run in (`lint` also takes the
  folder as its argument), else the only one. They read its `src/` and `tables/`; `symbols` writes its `symbols.toml` and
  `next` reads its `queue.toml`. `include/` stays at the top.
- An `x86gate` command takes its default files (the list, the open list, the module file, the start list, the tables) from
  the folder of the program it runs in, or of the only one. Source paths in the lists stay relative to the repository's top.
- The landing and verifier services serve one list: name it, and the open list, in their configuration.

A repository without `[[version]]` keeps its files at the root, as before.

Checked against the script on True Love, SimAnt, SWAT 2 and Widget Workshop: `--check`, the text, `--json` and the report are the
same (the report byte for byte, with the time and commit pinned), against the scaffold's template filled in for the project; and
for Widget Workshop against its own script, apart from the keys it does not write (`schema`, `site`, `programs`) and the
import thunks that `program_functions` now leaves out. A fixture of
every problem the script reports gives the same lines. Differences: a missing `ghidra_functions.txt` or STATUS.md is exit 2
with a message (the script died with a traceback); keys of a `[[module.library]]` table that are not `start`, `end`, `name`
and `basis` come after those, sorted; a file name matches the prefix pattern with its case.

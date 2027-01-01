---
name: reddington
description: >-
  Use before any matching work in this repository (drafting, permuting, checking or counting functions) and before
  writing any script or tool for it. Says which reddington-x86gate command does which job and in what order.
---

# Using Reddington

Reddington makes the matches. You choose the command, read its report and improve its drafts. Before you write a
script, a search loop or a new tool, find the job in the table below. If a command does most of it, use or extend that
command.

Every command is `reddington-x86gate <command>`; without one it checks a single function. Its section in Reddington's
`docs/X86-GATE.md` or `docs/X86.md` (files of Reddington's own repository, not of this one) has the flags. Read that
section the first time you use a command in a session.

`reddington-x86gate help` lists the commands, and `reddington-x86gate <command> --help` prints a command's flags. A help
request never acts.

Run the gate as `reddington x86gate <command>`: a separate `reddington-x86gate` on `PATH` may be an
older build, unless `reddington-x86gate --version` prints the version `reddington --version` prints.
These tools are one binary: `reddington x86gate <command>` is `reddington-x86gate <command>`, and a copy or link of
`reddington` under the second name works as it. It updates itself: `reddington --update` (or `--update --check`, or
`--update-from <GitHub URL>`).
The first run of a new release of the client or of
`reddington tools` in this repository writes the template's files again, this one too, but only those no
person changed; it names each one. `reddington refresh --check` says what it would write. Commit what it changed,
with `.reddington/written.sha256`.

## Where a program's files are

`.reddington/scaffold.toml` says. With `[[version]]` entries, each program of each version has its own folder,
`targets/<version>/<prefix>/`, with `src/`, `ghidra_functions.txt`, `tables/`, `functions.toml` and `open.toml`; a
program whose bytes are the same in several versions is in `shared/<prefix>/`, shared headers are in `include/`, and the
program files are in `orig/<version>/`. Run a gate command from inside the program's folder, and it takes that folder's
lists and tables. Source paths in a list are written from the repository's top. Without versions the same files are at
the top of the repository; `scaffold --migrate` moves them once a release switches it on, which is the maintainer's
choice and not yours.

## Which command

| You want to | Command |
|---|---|
| start a project's folder | `scaffold` |
| list the functions of a program and name what they call | `map` |
| name library functions, which nobody needs to write | `libmatch`, or `libmap` for a 16-bit program |
| see a program's modules | `survey` |
| say which compiler release a program was built with, from signature stores | `identify` |
| see what is left, by shape | `census` |
| write or check the list of open functions | `open` |
| read a Borland type descriptor | `typeinfo` |
| work out the layout of each C++ class of a Visual C++ program, and write its header | `classes` |
| write or check the symbol file | `symbols` |
| read one function's disassembly | `disasm` |
| find which compiler switches reproduce some functions | `switches` |
| write the tables of a Borland program's classes and virtual tables | `tables` |
| check the sources' text: no forced code, no fixed address | `lint` |
| link a Borland program again with the matched sources and compare every byte | `relink` |
| match the destructors of the classes the type records name | `destructors` |
| match getters, setters, wrappers, constructors and destructors | `rounds` (`seeds` writes one round of it) |
| match code that equals a matched function except for addresses | `twins` |
| write assembler sources for hand-written functions of a 16-bit program | `asm16` |
| find the matched source to learn from | `similar` |
| write drafts from the closest matched source, then `search` them | `basedon` |
| get a first source for any other function | `draft` |
| find handwritten functions and write their assembler sources | `asm` |
| turn a draft that is close into a match (the permuter) | `search` |
| gather the near misses of all searches, find the missing rewrite | `nearmiss`, then `search --shake` or `--depth` |
| keep the best of many attempts at a function: a match, or strictly nearer than the one kept | `keep` |
| see which open sources now match, and which come nearest | `score` |
| give a function a guessed name, marked with its source and confidence, or list the names | `name`, `name --list` |
| try the search on every open function, or on a folder of drafts, and keep what improves | `sweep` |
| tell a decompiler how each function is called | `shapes` |
| see where a source's instructions differ from the target's | `diff` |
| add the exception clean-up routines that come with matched parents | `cleanups` |
| write a draft again with fewer gotos, doing the same | `unjump` |
| reuse the matches of another release or program | `port` |
| use another project's decompiled C, even if it does not build | `adopt`, then `port` and `search` |
| prove a whole list | `regress` |
| prove the image, with the compiled bytes in it | `stitch` |

The permuter has one table of rewrites (Reddington's `docs/GENERATORS.md`, not a file of this
repository). `search` puts rewrites together by chance and keeps what comes nearer. The worker's `permute`
generator tries every single rewrite in order. A missing rewrite is a new row in that table, never a second engine.

## Assembly and based pointers

- `__asm`, `_asm` and `asm` pass only in a source file (not a header) whose functions the gate itself finds hand
  written, from their bytes in the program (instructions no compiler writes, such as `stc`). A source, a comment or
  the function list cannot claim it. Never use inline assembly to force a match: it is refused with
  `forced assembly is not allowed`. Do not `#include` a source file that holds assembly.
- `__based` passes only as `extern TYPE __based(__segname("NAME")) name;` on its own line in a source file, under the
  16-bit Microsoft compiler, and the gate checks the segment against the program. Everything else with `__based` is
  refused.
- `_emit`, `__emit__`, `naked`, `__naked`, `__pragma`, `_Pragma` and `.byte` are refused always.

## Order of work

1. `map`, `libmatch`, `census`: know what there is and what is not yours to write.
2. `rounds`, then `twins`. They cost minutes. Run `twins` and `port` again whenever many new matches are in.
3. `draft` for all the rest, then `search`, smallest functions first.
4. `port` to the other release. `regress` on every list before a commit.
5. `nearmiss` the runs and `search` the near misses again with a larger `--shake`, or with `--depth 2` to try every
   rewrite and every pair of them in place of chance (the two exclude each other). Look at the largest groups of what is
   left in `faults.csv`, which groups by the instructions that are missing and not by the size. A fault that many share
   belongs in `draft` or in the table of rewrites, with a regression test.
6. Only then work on single functions by hand, first difference first. Each change you make by hand is a rewrite that
   the table lacks: put it there, with a test, and search the others again.

## The compiler decides the spelling

Name the compiler with `--compiler` on `draft`, `adopt` and `search`. Its profile names a dialect, and each stage asks
that dialect and nothing else: `draft` and `adopt` for `bool` or `!!`, the string-instruction switch, the frameless
switch, dead-code endings and a second draft as C; `search` for the switch sets worth trying and the endings; the gate
for line numbers and batches. Reddington's `docs/X86-GATE.md` has the table. A compiler habit that is missing is a
field of the dialect, never a test of the compiler's name in a command.

## Traps

- Only `SAME` with `--max-masked 0` is a match. `SAME-MOVED` is counted apart. `search` and `rounds` propose;
  `regress` decides.
- `--furthest` leaves out functions whose best draft is far away. A large function that was "searched" may never have
  been tried: look for a `tried` of 1 or so in `search.csv`.
- A list and a program of different releases give 0 matches without an error. If a run solves nothing at all, check
  the target.
- A draft that does not compile is a fault of `draft`. Count them; do not skip them.
- One process per CPU core, each with its own `--shard i/n` and `--out`.
- A command that stops early has still written what it found: read its output folder before you run it again.

## Handing work in

Reddington's `docs/working-on-a-project.md` (a file of Reddington's repository, not of this one) has the full rules.
In short:

- Results that Reddington proves (`rounds`, the client) reach `main` by landing, with no pull request by hand.
- Work done by hand goes on a branch named `agent/<topic>`, committed and pushed regularly. Never push to `main`,
  never merge, and open a pull request only when the maintainer asks.
- `SAME` is a match. A lower `DISTANCE` for a function that is still `DIFFERENT` is progress too: commit it, and quote
  the old and the new DISTANCE line in the message.
- When Reddington itself is wrong, write the case in `reddington/GAPS.md`, and put any fix as a `git format-patch` file
  in `reddington/patches/`.

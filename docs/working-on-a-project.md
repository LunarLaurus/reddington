# Working on a project with Reddington

This page is for anyone who adds matches to a decompilation project that uses Reddington. It is not about changing
Reddington itself. There are two ways to take part:

- **Running the client.** You run Reddington's client against a project. It takes work from the project's server,
  proves each result with the gate, and sends it back. You push nothing.
- **Driving the gate in the project's repository.** You, or an agent working for you, write sources in a clone of the
  project and prove them with `reddington-x86gate`. This page sets out how that work is handed in.

A project's own `AGENTS.md` says how to match a function there, and what may never be committed. This page covers what
counts as progress and how work reaches the project.

## Running the client

Follow [the contributor quickstart](quickstart.md). [The client page](client.md) gives the details. You need your own
copy of the game. The client never uploads it: only its hash is recorded.

## Driving the gate

### The compiler

Use the compiler that the project's `docs/TOOLCHAIN.md` names. Where an
[Anachron-R](https://github.com/LunarLaurus/anachron-r) recompilation of that compiler exists, it runs natively on
Linux. Its README's status table says which programs are checked against the original. You bring the compiler: each
recompiled program reads your own copy of the original's files.
Reddington's [x86 compilers page](X86-COMPILERS.md) lists the profiles the gate knows.

### How work reaches main

The usual way is through Reddington. The client's results, and the output of commands such as `rounds`, are proved
`SAME` by the gate and land on `main` as one batch (see [landing](LANDING.md)). Nobody opens a pull request by hand
for them.

Work done by hand in a clone of the project follows these rules, for people and agents alike:

- Work on a branch of your own, named `agent/<topic>` (for example `agent/goinventory`).
- Commit and push that branch regularly, so no work is lost.
- Never push to `main`, and never merge.
- Open a pull request only when the maintainer asks for one.

The maintainer gathers such branches into one pull request, and `regress` checks every list in it before it merges.

### What counts as progress

A function is matched only when the gate prints `SAME` with `--max-masked 0`.

A function that is still `DIFFERENT` but has come nearer is progress too, and worth a commit. The gate ends a
`DIFFERENT` line with the distance, in single-function mode and on each row of `regress`:

```text
DIFFERENT ...; DISTANCE order=3 size=0 slots=0 regs_local=1 regs_eval=0 bytes=4
```

These numbers are only an example of the format. The fields are compared in that order: `order`, then `size`, `slots`,
`regs_local`, `regs_eval` and `bytes`. An earlier field outweighs every later one, so a lower `order` is nearer even
when `bytes` grew. All zero with `DIFFERENT` means the shape is right, and a call or an import points at the wrong
target.

When you commit a step that came nearer, quote both DISTANCE lines, the old and the new, in the commit message, and
leave the function's `OPEN:` comment up to date. Never report a distance from memory.

Three commands do the bookkeeping of attempts (the rules are in [the gate's page](X86-GATE.md), under `keep`).
`keep --candidate NEW` gates a new source and the one kept, and writes the new one only when it matches
or is strictly nearer. It writes the header and the `DISTANCE` line from the gate's answer, and never replaces a
`MATCH`. `score --candidate src` gates every open source and lists them nearest first. `diff --candidate src/f.cpp`
shows the target's instructions beside the source's. All three need the open list (`--functions
.reddington/open.toml`) and a first line like `// 0x00401000 OPEN size=10`.

### Assembly and based externs

The gate allows what the program's own code had, and refuses what would force a match.

- `__asm`, `_asm` and `asm` are allowed only in a source file (not a header) whose functions are all hand written in
  the program. The gate decides that itself, from the function's bytes at its address in the program: instructions
  that no compiler of the era writes (`stc`, `clc`, `pushad` and a few more; `docs/X86-GATE.md` lists them). A comment
  or a note in the source cannot say it, and neither can the function list. A file whose function shows none of those
  signs is refused: `_asm in a function with no sign of hand-written code (forced assembly is not allowed)`. A
  hand-written function in one file never blocks another function. A function that is hand written but shows none of
  the signs needs a separate `.asm` module (`reddington-x86gate asm` writes one for each) or a fix to the sign list.
  Never use assembly to make a function match; write the C or C++ first.
- Do not `#include` a source file that holds assembly or a based extern. Include headers only.
- `__based` is allowed in one form, in the C sources of a 16-bit program (under its C compiler and its assembler):
  `extern TYPE __based(__segname("NAME")) name;` on a line of its own, in a source file. The gate checks that the
  function uses the name and that the program puts it in the segment that `NAME` loads. Every other use is refused, and
  under every 32-bit compiler.
- `_emit`, `__emit__`, `naked`, `__naked`, `__pragma`, `_Pragma` and `.byte` are refused everywhere.

### When Reddington is wrong

Sometimes the gate or a command is at fault and not the source. An example: the gate counted the padding after a
function that ends in a jump back into itself, so a source with the right bytes was reported `DIFFERENT` on size. When
you find a case like that:

1. Write it down in the branch, in `reddington/GAPS.md`. Give the function's address, the gate's own line, and the
   cause as far as you know it.
2. If you can fix it, clone [Reddington](https://github.com/LunarLaurus/reddington) at the release you run. Make the
   change in Go, with a test, and run `gofmt` and `go test` on the package you touched. The tests use made-up bytes,
   never a game's bytes or addresses. Do not add Python files.
3. Save it with `git format-patch` as `reddington/patches/NNNN-<short-name>.patch` in your branch.

The maintainer takes patches into Reddington. Never change the gate you are running to make a function pass.

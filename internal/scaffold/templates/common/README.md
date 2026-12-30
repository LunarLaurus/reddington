# @@TITLE@@ decompilation

C++ that the original compiler turns back into the bytes of @@TITLE@@'s program, `@@EXE@@`
(@@PUBLISHER@@, @@BUILD@@).

You need your own copy of the program. This repository holds no program files and no compiler.

## State

See `STATUS.md`. A function counts as matched only when the Reddington gate prints `SAME` for it. Every one is
plain C++: no inline assembly, no bytes written as data, no fixed addresses, no padding to steer the layout. A
function or global that is not written yet is named after its address (`fn_00401000`, `g_00402000`), and the
gate checks each such reference against the original.

## Layout

| path | what |
|---|---|
| `src/@@PREFIX@@_<address>.cpp` | one function each; its first line gives address, `MATCH`, switches and size |
| `.reddington/functions.toml` | the list the gate judges |
| `ghidra_functions.txt` | every function start Ghidra finds in `@@EXE@@`; progress is counted against it |
| `docs/TOOLCHAIN.md` | the compiler, and how it was identified |
| `orig/` | put `@@EXE@@` here; it is never committed |
| `site/` | the progress page |

## Checking a function

With Reddington's x86 gate and the compiler (@@PRODUCT@@):

```sh
reddington-x86gate regress --target orig/@@EXE@@ \
  --functions .reddington/functions.toml --functions-sha256 <sha256 of that file> \
  --compiler-dir <your compiler folder> --compiler @@COMPILER@@ --symbols-from-names --max-masked 0
```

Only `SAME` counts.

## Contributing

Work is handed in as Reddington's [working on a project][guide] describes.

[guide]: https://github.com/LunarLaurus/reddington/blob/main/docs/working-on-a-project.md

## Progress

```sh
reddington tools progress --status STATUS.md --output site/progress.json
```

`.github/workflows/pages.yml` and `check.yml` run Reddington at the release they pin by version and SHA-256. The
pre-commit hook (`git config core.hooksPath .githooks`) needs `reddington` on PATH and refuses a commit without it.

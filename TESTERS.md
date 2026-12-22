# For testers

This repository is a snapshot. Each release is **one commit** (`Release vX.Y.Z`, tagged) on top of the last, so the history is the
list of releases. The day-to-day history lives elsewhere and is not part of this repository.

## What to try first: the x86 gate

`reddington-x86gate` checks whether a source file, compiled with the project's pinned compiler (Borland C++ 4.5x today; MSVC is
not supported yet), produces the same bytes as one function of a Win32 executable. It is what decides a match for an x86
project, and the thing most worth running on your own machine.

```sh
go build -o reddington-x86gate ./cmd/reddington-x86gate

# one function
./reddington-x86gate --target TARGET.EXE --functions list.toml --function fn_0043c8a4 \
    --compiler-dir /path/to/your/BC45 --include-dir include --symbols symbols.toml --symbols-from-names --flags-from-header

# a whole list
./reddington-x86gate regress --target TARGET.EXE --functions list.toml --compiler-dir /path/to/your/BC45 \
    --include-dir include --symbols symbols.toml --symbols-from-names --flags-from-header --max-masked 0
```

You supply the executable and the compiler yourself: neither is in this repository and neither is licensed by it. The gate pins the
function list and the symbol map by SHA-256 (`--functions-sha256`, `--symbols-sha256`); checking that your executable is the right
build is up to you (a project publishes the hash it uses). `docs/X86-GATE.md` has every flag, every exit code and
what each check does.

**What changed in this release.** `--include-dir` passes a project's header directory to the compiler; a source that holds
several functions is matched by the position of each function's header line; `behind=N` on a header covers the static
init and exit code the compiler writes after a function; and the inline code and type descriptors the compiler writes for a file
are compared byte for byte, so a source that names a class differently from the original no longer passes. The client takes
`--target` for your copy of the target, ROM or executable.

**Known limits, so they do not cost you an afternoon.** A reference to a static or a symbol the project's symbol map does not
hold is masked, so `--max-masked 0` fails until the map supplies it; when the reference sits in inline code, the line names the
first missing symbol. Switch sets
other than the allow-listed ones are refused (exit 2), on purpose. MSVC objects are read but not supported: see `docs/X86.md`.

When a function does not match, the one-line answer ends with a distance:

```
DIFFERENT byte 17 (address 0x00401011) differs; DISTANCE order=0 size=0 slots=2 regs_local=0 regs_eval=1 bytes=3
```

It is a tuple, ranked left to right, and all zero is a match: instructions in a different order (after registers, frame offsets and
addresses are masked), a difference in size, frame slots (a local in the wrong place), register choices (callee-saved, then
evaluation registers), and differing bytes. It contains only counts, never the bytes of the target.

## Sending changes

Pull requests here are welcome. They cannot be merged here: the maintainer ports an accepted change to the internal repository,
and it appears in the next release commit, with your name in the message. Say clearly what you ran and quote the tool's own output.

## What is licensed

The code and documents in this repository are under the Apache License 2.0 (`LICENSE`). Third-party modules keep their own
licences (`NOTICE`). No game, compiler or library is included or licensed.

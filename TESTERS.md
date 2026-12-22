# For testers

This repository is a snapshot. Each release is **one commit** (`Release vX.Y.Z`, tagged) on top of the last, so the history is the
list of releases. The day-to-day history lives elsewhere and is not part of this repository.

## What to try first: the x86 gate

`reddington-x86gate` checks whether a source file, compiled with the pinned Borland compiler, produces the same bytes as one
function of a Win32 executable. It is what decides a match for the Widget Workshop decompilation, and the thing most worth running
on your own machine.

```sh
go build -o reddington-x86gate ./cmd/reddington-x86gate

# one function
./reddington-x86gate --target WIDGET.EXE --functions list.toml --function ww_0043c8a4 \
    --compiler-dir /path/to/your/BC45 --symbols symbols.toml --symbols-from-names --flags-from-header

# a whole list
./reddington-x86gate regress --target WIDGET.EXE --functions list.toml --compiler-dir /path/to/your/BC45 \
    --symbols symbols.toml --symbols-from-names --flags-from-header --max-masked 0
```

You supply the executable and the compiler yourself: neither is in this repository and neither is licensed by it. The gate pins the
function list and the symbol map by SHA-256 (`--functions-sha256`, `--symbols-sha256`); checking that your executable is the right
build is up to you (the Widget Workshop project publishes the hash it uses). `docs/X86-GATE.md` has every flag, every exit code and
what each check does.

**Known limits, so they do not cost you an afternoon.** The gate does not yet pass an include path, so a source that includes the
project's own `include/` headers (the whole-file gadget modules, for example) fails with COMPILE-FAILED; it also expects each list
entry to carry a `symbol`, which a class member in a multi-function file does not. Both are next on the list. Switch sets other than
the allow-listed ones are refused (exit 2), on purpose.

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

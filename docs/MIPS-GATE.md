# The MIPS gate

`reddington-mipsgate` (also `reddington mipsgate`) decides whether one candidate source reproduces one function of a
MIPS program: a PlayStation 2 executable or a Nintendo 64 ROM. It is the MIPS counterpart of the
[x86 gate](X86-GATE.md), and it is not the whole-ROM gate of [N64-IDO53.md](N64-IDO53.md).

## What it does

It scans the function's source and every file of the tree that it can include, and copies exactly those files to a
scratch directory. The pinned compiler preprocesses the source there; the gate checks the expanded text and compiles
that text, not the source again. It then cuts the function out of the object by its symbol and compares every word with the target over the declared
size.

Relocations are applied before the comparison, from the project's symbols: `R_MIPS_26`, `R_MIPS_HI16` with
`R_MIPS_LO16`, `R_MIPS_32` and `R_MIPS_GPREL16` (which needs the symbol `_gp`). A reference that resolves to another
address than the target holds is `DIFFERENT`. Any other relocation type is `DIFFERENT`.

A field the gate cannot resolve is masked and counted, and `--max-masked` (default 0) limits it. That is a symbol the map
does not hold, and also any reference into the object's own data (`.rodata`, `.data`, `.bss`): the gate does not check
data tables, jump tables or literals yet, so a function with a `switch` table or a floating point constant in the
object's own data is not `SAME` at the default limit.

## Compilers

| `--compiler` | Driver under `--compiler-dir` | Runs | Byte order |
|---|---|---|---|
| `ee-gcc-2.9-991111` | `bin/ee-gcc.exe` | under wine | little |
| `ido-5.3` | `cc` (the recompiled IDO) | natively | big |

Under wine, set `--runner wine` or leave it empty, and give wine a prefix it owns (`WINEPREFIX`).

Each compiler has an allow list of switches. No switch that names a file or a program is on it.

## The function list

```toml
[[function]]
name = "func_80001000_2000"
source = "src/example.c"
address = "0x80001000"
offset = "0x00002000"   # a ROM target only: where the bytes are in the file
size = 56
flags = "-O2 -mips2 -32 -G0"
```

An ELF target is read by `address`; a z64 ROM is read by `offset`. Byte-swapped dumps (v64, n64) are refused. An open
function has `gap` in place of `size`, declares `size=` in its source header and must end in `jr $ra` and its delay slot.

## Symbols

`--symbols` takes the same file as the x86 gate (`[[symbol]]` with `name` and `address`). `--symbols-from-names` also
resolves names that state their address, such as `func_80001000_2000` and `D_80002000`; an entry of the map wins.
`--symbols-from-names` trusts the name, so use it only where the names come from the project's own splitting.

## Commands

```sh
reddington-mipsgate --target SLUS.bin --functions list.toml --function name --compiler ee-gcc-2.9-991111 \
    --compiler-dir ee --symbols symbols.toml
reddington-mipsgate regress --target rom.z64 --functions list.toml --compiler ido-5.3 --compiler-dir ido \
    --include-dir include --symbols-from-names
```

Exit codes: 0 same, 1 different, 2 not compiled or refused, 3 bad arguments or an unreadable file.

## Refused sources

A source that is not `.c`, `.cc`, `.cpp` or `.cxx`, an `#import`, the trigraph `??/`, inline assembly (`asm`, `__asm`, `__asm__`), `INCLUDE_ASM`, `GLOBAL_ASM`, `.byte`, `.word`, placing things in a named
section, any `#pragma` other than `pack` and `once`, and an `#include` of a macro, an absolute path or a `..` path.

Under `ido-5.3` the line `#pragma GLOBAL_ASM(...)` is allowed: IDO writes no code for it, and asm-processor, which would,
is never run. A partly matched file therefore compiles, and a function it still takes from assembly is not found.

The scan follows includes, not the whole tree as the x86 gate does: a splat project holds assembly for its open functions,
and its tools hold more. The compiler can open nothing the scan did not read: wine, which finds a file whatever the case of its name, runs in the
copy. The expanded text is checked for the same words, so a name pasted together from halves is refused, and a directive
in it other than a line marker or an allowed pragma is refused too. Include lines are followed whatever conditionals surround them, beside the including file and in
every `--include-dir`.

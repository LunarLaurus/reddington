# Legacy x86 compilers: what changes the bytes

A reference for matching x86 functions built by Microsoft Visual C++ 5.0, 6.0 and 7.1 and Borland C++ 5.x. It covers
how to tell compiler builds apart, which switches change the code, and how x87 floating point and the calling
conventions show up in a function's bytes. [X86.md](X86.md) describes how the gate uses this; [X86-GATE.md](X86-GATE.md)
lists its flags. For measured notes on modern 64-bit MSVC (2012, 2017 and 2019), see [X64-COMPILERS.md](X64-COMPILERS.md).

Each claim is marked with where it comes from:

- **Measured** - run here with a staged copy of the compiler, or read from a real executable.
- **Documented** - from the vendor documentation or the Intel manual listed in [Sources](#sources), not yet checked
  against a staged compiler.

Treat a documented claim as a hypothesis until a probe compiled with the exact compiler confirms it.

## Four kinds of sameness

"Same bits", "same behaviour" and "same bytes" are different claims. A port or a match can meet one and fail another.

| Level | Means |
|---|---|
| Source | The reconstructed source builds. |
| Semantic | The program behaves the same: integer rules, layout, evaluation order, exceptions, FP environment. |
| Numerical | Selected calculations return the same bits. |
| Binary | Recompiling with the original compiler gives the same bytes. |

The gate checks the last one only. A function that returns the right numbers can still be `DIFFERENT`, because register
allocation, spills, instruction selection and scheduling all show in the bytes. A `SAME` function is byte-identical; it
does not prove that the source is the original source.

## Telling compiler builds apart

### Microsoft: the object's `@comp.id` is the `C2` build (measured)

Every object a Microsoft compiler from Visual C++ 6.0 on writes carries an absolute symbol `@comp.id`: the product id in
the high 16 bits (C or C++ compiler) and a build number in the low 16. The linker copies one entry per kind of object,
with a count, into the executable's Rich header.

**The build number is the build of the back end, `C2.DLL`, not of `CL.EXE`.** Measured with six staged trees:

| `CL.EXE` | `C1XX.DLL` | `C2.DLL` | Stamp (C, C++) |
|---|---|---|---|
| 12.00.8168 | 12.00.8472 | 12.00.8447 | `0x000a20ff`, `0x000b20ff` (build 8447) |
| 12.00.8804 | 12.00.8867 | 12.00.8799 | `0x000a225f`, `0x000b225f` (build 8799) |
| 12.00.8804 | 12.00.8964 | 12.00.8966 | `0x000a2306`, `0x000b2306` (build 8966) |
| 12.00.8804 | 12.00.8964 | 13.00.9044 (Processor Pack) | `0x00302354`, `0x00312354` (build 9044) |
| 13.10.3077 | 13.10.3077 | 13.10.3077 | `0x005f0c05`, `0x00600c05` (build 3077) |

So:

- **`CL.EXE` alone does not identify a build.** Four different Visual C++ 6.0 back ends ship behind the same 12.00.8804
  driver, and a tree whose `CL.EXE` says 8168 can stamp 8447. Pin the whole compiler directory, not the driver.
- **The Processor Pack is a different product id** (`0x30`/`0x31` instead of `0x0a`/`0x0b`).
- **One executable can hold several builds.** One real Visual C++ 6.0 executable lists 266 C++ objects of build 9044 and
  3 of build 8168. A Rich header names every build that contributed, not only the main one.
- **A linker version is not a compiler build.** Linker 6.00.8447 ships with several compiler builds.
- **Visual C++ 4.1 writes no `@comp.id` either** (measured: `CL.EXE` 10.10.6038 under wine). Its profile is `msvc-4.1`;
  the compiler directory is the toolset's `MSDEV` folder. Visual C++ 4.2 has the same file names, so the gate tells the
  4.0, 4.1 and 4.2 drivers apart by the hash of `CL.EXE` and refuses one asked for as another. The target itself cannot
  be checked: a program built by these releases carries no stamp to check it against.
- **Visual C++ 5.0 writes no `@comp.id`** (documented by the projects that use it). Its executables' Rich headers list
  only the linker (5.10) and `cvtres`, so the compiler build cannot be read from the target.

The gate's compiler profiles use exactly this: a profile lists the stamps its compiler was measured to write, the
target's Rich header must list one of them, and every compiled object must carry one.

### Borland: no Rich header

Borland's linkers write no Rich header and its compilers no `@comp.id`. A Borland build is identified by the run-time
library banner year the executable carries, the library modules found byte-exact in it, and the linker's signs (TLINK32
and ILINK32 differ in section names, `.idata` flags and TLS directory size, not in the linker version field). The
matching kit used with Borland projects documents the method.

### Missing compiler parts fail without a message (measured)

A Visual C++ 6.0 `CL.EXE` whose directory lacks `MSPDB60.DLL` exits 0 and writes no object. The gate's profiles list
the files each compiler needs and name the missing one before compiling.

## Switches that change the code

All documented unless marked.

### Visual C++ 5.0 (cl 11.00.7022)

- `/G3`, `/G4`, `/G5`, `/G6`, `/GB` choose the processor to tune for, and change instruction selection and scheduling.
- `/Op` is the old floating-point consistency switch. It is not the same as a modern `/fp:precise` or `/fp:strict`.
- `/Oy` omits the frame pointer: `EBP` becomes a general register and a function need not have an `EBP` frame.
- `/Oi` turns some library calls into inline instructions; `/Ob` controls inlining. Both move function boundaries and
  the lifetime of x87 registers.

### Visual C++ 6.0 (driver 12.00.8804 in most trees)

- `/GB` ("blend") maps to `/G5`. `/G6` can grow code to avoid Pentium Pro partial-register stalls. Read what the exact
  compiler does, not the switch name.
- `/QIfist`, where a build accepts it, drops the `_ftol` helper: a float-to-integer conversion then rounds with the
  current x87 rounding mode instead of truncating.
- **Function padding in the object (measured).** Each function's COMDAT section is padded to 16 bytes with `nop` inside
  the object, so a 4-byte getter compiles to a 16-byte section. Visual C++ 7.1 does not do this for the same source.

### Visual C++ 7.1 (cl 13.10.3077, link 7.10.3077)

- Named return value optimisation in optimised builds (`/O1`, `/O2`, `/Og`, `/Ox`), and new inlining heuristics: do
  not expect Visual C++ 6.0 and 7.1 to give the same constructor, copy or return-by-value sequences.
- `/GS` adds a security cookie to some functions, which changes the prologue, the epilogue and the stack layout. It is
  not application logic. It is off by default in this version.
- `/Op` still exists; it was removed in Visual C++ 2005.
- Leaf functions as small as a field getter give the same bytes at `/O1` and `/O2` (measured on ten functions), so they
  cannot pin the optimisation switch.

### Borland C++ 5.x (BCC32)

- `-ff` (fast floating point) optimises floating-point code without regard to explicit or implicit conversions; it is
  off by default. `-f-` means no floating-point support at all, not a normal setting.
- A switch works around the Pentium FDIV defect; such a build has unusual division sequences that are not ordinary
  arithmetic.
- Calling conventions: `-pc` (or `-p-`) is C, `-p` is Pascal, `-pr` is Borland's register convention (the same as
  declaring every function Borland `__fastcall`).
- `-po` (FastThis) is a separate switch for member functions, off by default. FastThis member functions are mangled
  differently. Do not treat `-pr` and `-po` as one thing.
- Borland's register convention is not Microsoft's `__fastcall`, and Borland name mangling is not Microsoft's.

## x87 floating point in a function's bytes

Documented (Intel manual), and the reason two functions with the same C++ expression can differ.

- **The registers are a stack.** `ST(0)` to `ST(7)`, each 80 bits (15-bit exponent, 64-bit significand). Loads push,
  `...P` forms and `FSTP` pop, `FXCH` swaps. The order of `FXCH` and operand forms is part of the match.
- **Every spill is a rounding point.** A value kept in a register stays extended. `FSTP` to a `float` or `double` slot
  rounds to that format, and reloading with `FLD` cannot recover the lost bits. So the compiler's register allocation
  decides where rounding happens: inlining, an extra local or a different optimisation level can change both bytes and
  results. `FSTP` to an 80-bit slot does not round.
- **The control word.** Precision control (bits 8-9: 24, 53 or 64 bits), rounding control (bits 10-11) and six
  exception masks (bits 0-5). After `FNINIT` it is `0x037F`, but the run-time library may change it; read it live with
  `FNSTCW`. Precision control affects add, subtract, multiply, divide and square root, not the exponent range.
- **Float to integer.** C truncates toward zero. `FISTP` uses the current rounding mode, which is why the compilers call
  a helper (`_ftol` in Visual C++ 6.0, `__ftol2` in later versions). A direct `FISTP` in a target means `/QIfist` or a
  known rounding mode; `FISTTP` needs a later processor.
- **Comparisons.** The classic form is `FCOM`/`FUCOM`, then `FNSTSW AX` and `SAHF`, with the parity flag carrying the
  unordered (NaN) case. `FCOMI`/`FUCOMI` set the flags directly but need a P6 processor. `FCOM` and `FUCOM` treat quiet
  NaNs differently. These are different instructions and different bytes.
- **Math functions.** `sin`, `sqrt`, `pow` and the rest may be an x87 instruction, an intrinsic, or a run-time library
  call, depending on `/Oi` and the library. They are not interchangeable bit for bit.

## Calling conventions

### Microsoft x86

| Convention | Arguments | Cleanup |
|---|---|---|
| `__cdecl` | stack, right to left | caller |
| `__stdcall` | stack, right to left | callee |
| `__fastcall` | first integer or pointer arguments in `ECX` and `EDX`, the rest on the stack | callee |
| `__thiscall` | `this` in `ECX`, the rest on the stack | callee, for fixed arguments |

Floating-point results come back in `ST(0)`. Variable arguments and aggregate returns are special cases; read the caller
and the callee rather than trusting the convention's name.

### Borland

Read both the call site and the callee: where the object pointer is, which registers carry arguments, the stack order,
who cleans up, the saved registers and the mangled name. Secondary sources put the FastThis object pointer in `ESI`;
treat that as a candidate until the build's switches and the call sites confirm it.

## Probes before claiming a match

When a function will not match, compile small probes with the exact compiler and candidate switches before changing the
source further:

- float and double arithmetic, with and without a stored intermediate;
- float to int and double to int, positive and negative fractions;
- comparisons against zero, infinities and NaN;
- extra register pressure, to see where the compiler spills;
- constructors, copies, return by value and virtual calls, for layout and calling-convention work.

Keep each probe's source, command line and object bytes. Report a numerical match and a byte match separately.

## Sources

Documented claims come from:

- Computer History Wiki, *Visual C++ 5.0*: version and option list (`/Op`, `/G*`, `/Oi`, `/Oy`).
- R. B. Dannenberg, Carnegie Mellon University, *Developing Optimized Code with Microsoft Visual C++ 6.0*: `/G5`, `/G6`,
  `/GB`.
- Microsoft Learn: *`/Oi` (Generate Intrinsic Functions)*, *`/QIfist` (Suppress `_ftol`)*, *Visual C++ What's New 2003
  through 2015*, *`_control87`, `_controlfp`*, *Floating-point migration issues*, *x64 calling convention*.
- Borland, *Borland C++ Version 5.0 User's Guide* (1996): `-ff`, `-f`, the FDIV workaround, `-pc`, `-p`, `-pr`, `-po`.
- J. de Boyne Pollard, *The gen on function calling conventions*: Borland register and FastThis conventions (secondary).
- Intel, *Intel 64 and IA-32 Architectures Software Developer's Manual*, Volume 1, and the `FLD`, `FST`/`FSTP` and
  `FLDCW` instruction references: the x87 stack, formats, control word, precision and rounding.

Measured claims were taken on 2026-12-22 with the compiler trees staged for this work, by compiling a two-line probe and
reading the object's symbols, and by reading the Rich headers of real executables.

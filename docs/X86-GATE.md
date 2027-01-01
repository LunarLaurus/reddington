# The x86 gate: `reddington-x86gate`

`reddington-x86gate` answers one question: does this source file, compiled with the pinned compiler, produce the same bytes as
one function of the target executable? It is the verify command of an x86 project (see `X86.md` for the whole design). The
local checker an agent runs and the check the trusted node repeats are this same program.

## Usage

`reddington-x86gate help` lists the commands and `reddington-x86gate <command> --help` prints a command's flags
(see [Command line](CLI.md)).

```
reddington-x86gate --target TARGET.EXE --function fn_0043c8a4 \
                   --functions .reddington/functions.toml \
                   --compiler-dir <dir> [--runner native|wine] [--obj-format omf|coff] \
                   [--max-masked N] [--symbols symbols.toml] [--symbols-from-names] \
                   [--flags-from-header] [--functions-sha256 HEX] [--symbols-sha256 HEX] [--strict-paths] [--flags-file .reddington/flags]
```

Run it from the root of the scratch tree: the source path in the function list is relative to the current directory.

| Flag | Default | Meaning |
|---|---|---|
| `--target` | none, required | the target PE executable (PE32, i386 only) |
| `--function` | none, required | the `name` of an entry in the function list |
| `--functions` | `.reddington/functions.toml` | the function list |
| `--compiler-dir` | none, required | the root of the unpacked compiler |
| `--runner` | `native` | `native` runs the compiler directly; `wine` runs it as `wine <tool>` |
| `--obj-format` | `omf` | `omf` for Borland C++, `coff` for MSVC; a `--compiler` profile implies it |
| `--compiler` | none | compiler profile, for example `msvc-7.1`, checked once against the target's Rich header ([X86.md](X86.md#compiler-profiles)) |
| `--symbols` | none | a symbol map (below) used to resolve calls and globals |
| `--symbols-from-names` | off | resolve a fixup target named `fn_XXXXXXXX` or `g_XXXXXXXX` to that address (below) |
| `--functions-sha256` | none | pinned SHA-256 of the function list; a file that hashes differently is refused (exit 3) |
| `--symbols-sha256` | none | the same for the symbol map; needs `--symbols` |
| `--strict-paths` | off | require the function list and symbol map to lie outside the working directory (exit 3 otherwise) |
| `--suggest-symbols` | off | after a verdict that is not `SAME`, print the address the target implies for each name the symbol map lacks ([below](#suggested-symbols)) |
| `--max-masked` | `0` | how many unresolved fixup-covered bytes a `SAME` may contain |
| `--moved-blocks` | off | compare a function that is not `SAME` again, following the blocks a tool moved after linking ([below](#functions-whose-blocks-were-moved)) |
| `--flags-from-header` | off | take the switch set from the source header `flags=` (below); the list entry is used when the header has none |
| `--flags-file` | `.reddington/flags` | compiler switches that replace the list's `flags` when the file exists |

The function list entry has the keys `name`, `source`, `address`, `size` and `flags` from `X86.md`, and one optional key:

- `symbol`: the function's name as the compiler writes it, or any part of it that is unique. Borland writes `@f$qp1S` for
  `char f(S*)`, so `symbol = "f"` finds it. When `symbol` is empty the gate tries `name`, and then, if the object defines
  exactly one function, that one.
  For a Visual C++ function with an exception frame, `symbol = "?f@@YAXXZ|cleanup:N"` names routine N (from 0) of the
  clean-up segment (`.text$x`) behind that function: the routines that destroy its locals and members, and last its frame
  handler. The compiler numbers their labels afresh in every compile, so a list can name them only by position. The routines
  are cut after each `ret` or `jmp` that no earlier branch jumps past. A routine that is not there (no such parent, no
  clean-up segment, a position past the last) is "not found". A routine is gated by its bytes like any function, and a
  frame handler is judged as its parent judges it: its table and the funclets the table names are compared with the target
  from the handler on, and the run-time library's frame handler stays masked until the symbol map places it. The gate
  reaches the handler's jump twice, so it counts those four masked bytes twice: stricter than the parent's count. An entry
  that `open --find-parents` marks as matched with its parent is matched with the parent, and the worker refuses to work on
  it by name (see `docs/X86.md`, "Functions matched with their parent"); `cleanup:N` is for a routine that no parent's
  chain reaches, or for gating a routine while its parent is not yet `SAME`.

## What it does

1. Reads the list entry, then the target, and takes the function's `size` bytes at `address`. If those bytes are not all
   file-backed bytes of one section, it stops with exit code 3.
2. Scans the scratch tree before compiling. Every file with the extension `.c .cpp .cc .cxx .h .hpp .hh .inc` under the
   working directory (not only the function's source) is read, and the gate refuses the whole run (exit 2) if one has:
   `_emit`, `__emit__`, `naked`, `__naked`, `__pragma` or `_Pragma` as a whole word, or `.byte` anywhere, in every case;
   `__based` or `_based`, except the one declaration form of a based extern in a C source of a 16-bit program;
   `__asm`, `_asm` or `asm`, except in a source file whose functions are hand written (both under "Genuine assembly
   and based externs" below); a `#pragma` other than `pack`, `warn`, `argsused`, `message`, `once` and `hdrstop` (so
   `#pragma option`, `inline`, `startup`, `exit` and `comment` are refused, except that a header may name a library with
   `#pragma comment(lib, "name.lib")`, which changes no code); an `#include` whose operand is not a quoted
   or angle-bracket path, is absolute, or has a `..` segment; an `#include` of a name whose extension is not one of those
   above (an extensionless name is allowed in angle brackets, for a compiler header, when the tree has no such file); or a
   `#line` directive in any spelling. Directives are also read with continued lines joined and with `??=` and `%:`
   taken as `#`. Comments and strings are scanned too. A symbolic link with
   one of those extensions, a file over 4 MiB, and a source that resolves outside the tree through a link are refused.
   At the top of the tree two more names are refused, in any case: a `BCC32.CFG`, because BCC32 takes switches from it
   past the allow list; and `c1`, `c1xx` or `c2`, bare or with `.exe` or `.dll`, because `cl` starts its passes by those
   names from the directory it runs in, so the file would run in the compiler's place.
   The compiler switch text is scanned for the forbidden tokens as well, and there nothing is allowed: `__based`, `_asm`
   and the rest are refused in a switch whatever the compiler and the function.
3. Compiles the source into an object in a private scratch directory, with no shell. An original compiler runs in a
   directory there that holds links to the tree's folders and to the files at its top whose extension the scan reads
   (copies of those files where no link can be made), not in the tree: a compiler looks for more than sources where it
   runs, and only the top of that directory is searched. A recompiled compiler sees a directory that links every entry
   of the tree, which the two refusals above cover. Borland:
   `<dir>/BIN/BCC32.EXE -c <flags> -I<dir>/INCLUDE -o<obj> <src>`. MSVC: `<dir>/bin/cl.exe /c <flags> /I<dir>/include /Fo<obj>
   <src>`. Only switches on a per-compiler allow list are passed (see "Allowed switches"). With `--runner wine` the command
   is prefixed with `wine` and every path is written for Windows (see "Wine"); that path is only unit-tested and has not
   been run on a real Wine.
   Every C and C++ compile is also preprocessed by the compiler's own preprocessor with the same switches and include
   directories (`cl /E`; for Borland `CPP32.EXE` beside `BCC32.EXE`), because the compiler reads what the
   preprocessor makes of a source: a macro, of the tree or of a compiler header, can paste a forbidden word together,
   and a backslash at a line's end joins two halves of one. In that text a forbidden word passes only when the line it
   came from, in a scanned source or a compiler header, has it written. A disallowed `#pragma` passes only from a
   compiler header. Text that cannot be traced, or that cannot be read, refuses the compile. So a compiler header's
   macro that expands to `__asm` or `__emit__` in a source (such as `disable()` written as emitted bytes) is refused
   too. A recompiled Borland compiler needs a `cpp32-r` beside it (Anachron-R's `build-borland.sh` builds one); without it
   such a compile fails. The assembler families take assembly sources under the hand-written rule and are not
   preprocessed.
4. Reads the object and finds the function: an exact symbol name first, then a unique part of a name. In an OMF object the
   function's extent is its public symbol in `_TEXT` up to the next public symbol, or the end of the segment. Borland's
   inline functions and template members live in virtual (communal) segments and are found by name too. In a COFF object the
   extent is the symbol in its code section up to the next symbol in that section.
5. Handles every fixup (OMF) or relocation (COFF), that is every call target or data address the linker fills in. If the
   symbol map knows the fixup's symbol, the gate computes the value the linker would write and compares it with the target's
   bytes at that place (see "Symbol map"). Any other fixup is masked: its bytes are skipped and counted.
6. Compares the function with the target over the whole declared size. The object's function must be exactly `size` bytes
   long: there is no allowance for trailing padding.

The `DIFFERENT` line gives the position of the first differing byte and never the byte values, so the output does not
copy target bytes. The one exception is a resolved fixup that does not match: the line names the symbol and gives the expected
and the original address, never raw bytes (`fixup at 0x00401004 to "_printf": expected address 0x00402010, the target calls
address 0x00402000`), so a contributor can see which reference is wrong.

A masked byte is only a claim that the value comes from the linker. A `SAME` with masked bytes needs a link step or an address
check to confirm the masked values. That is why `--max-masked` defaults to `0`: a project allows masking on purpose.

## Genuine assembly and based externs

Assembly and based externs are allowed where the program's own code had them, and refused where they would force a
match.

**Inline assembly** (`__asm`, `_asm`, `asm`) is decided file by file, from the target's bytes:

- A file may hold it only if all of these hold: it is a source file (`.c .cpp .cc .cxx`, not a header); it is the
  `source` of at least one entry of the function list (or of the function being gated); and the target's bytes at the
  address of every such entry, over its `size`, show hand-written code. A file that no entry names, a header, and an
  entry with no size (an open function whose size is still in its source header) never qualify. A file of several
  entries needs all of them hand written, so that assembly cannot be put in a compiler-written function that shares a
  file with a genuine one.
- The list says only where a function is and how long. Whether it is hand written comes from the bytes, by
  `asmsrc.Genuine`. A comment, a header line or a file in the tree cannot say it.
- Each file is judged for itself. A hand-written source in the tree does not block the gate of any other function.
  A source with assembly and no hand-written function is refused whenever the tree is scanned, whichever function is
  gated.
- The refusal is `source refused: a.c: _asm in a function with no sign of hand-written code (forced assembly is not
  allowed)`.
- A source may not `#include` a source file (not a header) that holds inline assembly or a based extern: it would
  bring it into a function the list does not say has it. The refusal names both files.
- The signs (`asmsrc.Genuine`) are a strict subset of what `reddington-x86gate asm` lists, kept to instructions that
  no compiler of the era is known to write from C or C++. 32-bit: `clc stc cmc cli sti pushfd popfd pushad popad
  jecxz xlatb`. 16-bit: `clc stc cmc jcxz xlatb`. Both: a flag read straight after a call.
- Not signs, because a compiler writes them: `rcl` and `rcr` (long shifts), `in` and `out` (port intrinsics), `bt`
  and `bsf`, `std`, `loop`, `pusha`, `popa`, `pushf` and `popf` (an `__interrupt` function), `cli` and `sti` in
  16-bit code (`_disable`, `_enable`), and a lone jump through a pointer (a tail call).
- The set has not been measured against compiler output on a program, so it errs towards refusing. A 16-bit function
  that holds a jump table does not decode as code and is never flagged. A target that cannot be read, and a function
  outside the program, are never flagged.
- 16-bit programs (NE) are read with `ne.Parse` and the entry's `segment:offset`; 32-bit programs (PE) at the address.

**Based externs** (`__based`) pass in one form only, in a C source file and not a header, under the 16-bit Microsoft
family (`msc16`) or under a 16-bit assembler profile run against a 16-bit program (whose tree holds those C sources
beside the assembly): `extern TYPE __based(__segname("NAME")) name;` on a line of its own, one variable or array per line. Any
other use of `__based` or `_based` is refused, as it is for every 32-bit family. The 16-bit gate then checks each such
name against the program: the function must refer to it by that name, the symbol map must name it, and it must be in
the program segment that the selector of `NAME` loads. Otherwise the result is `DIFFERENT`. The form and the check
follow the patch that the SimAnt project wrote for its own functions.
A function list or open list may set `based_externs` (true or false) on an entry; it loads and decides nothing.

**Where no function is known**, nothing is allowed: the compiler switch text, and `landing` reading a batch (which has
no target and no compiler profile). `Variants.Compile` writes its spellings to a file that no entry names, so inline
assembly is refused in them, and a based extern passes there where it would pass in a source.

`_emit`, `__emit__`, `naked`, `__naked`, `__pragma`, `_Pragma` and `.byte` are refused everywhere. The `#pragma` allow
list and the refusals of data directives in `.asm` sources are unchanged. A separate `.asm` module (the `masm386`
family, which `asm` writes) was already allowed and is not scanned by this rule.

The scan reads every file each time it runs and keeps no result between runs. A cache of scan results must be keyed on
the content of the file, not on its size and time, because the answer for a file depends on its text and on the
target.

## Imports by ordinal

A program may import from a DLL by number alone, so a source that calls such a function has no name to resolve against.
The project writes a module-definition file for that DLL, commits it and passes it with `--import-def FILE`, once for
each DLL:

```
; only what this program imports, written by the project
LIBRARY THING.DLL
EXPORTS
    ?Show@@YGHPBD@Z @12 NONAME
```

The name is the one the compiler writes for the call (a C name without its underscore, a C++ name as decorated). An
entry whose ordinal the target does not import from that DLL is refused, so the file holds only what the program uses.
When the DLL lies beside the target, each ordinal must be one it exports, under that name if the DLL names it. Without
the DLL the names are the project's word, as a symbol map's addresses are. Commit no vendor `.def`, import library or
export listing.

## Symbol map

`--symbols FILE` names a TOML file of public names and addresses, never bytes:

```toml
[[symbol]]
name    = "_printf"
address = "0x004043ac"
```

For a 4-byte fixup against a mapped symbol, the expected value is `address + addend` for an absolute reference, and
`address + addend - (site + 4)` for a call or jump, where `site` is the virtual address of the fixup and the addend is the
value the compiler left in the object (plus any displacement the fixup record carries). The gate compares that value with the
target. A call to the wrong function is therefore a difference, not a masked byte. With a complete map, a function with calls
is `SAME` with `masked 0`. A fixup whose symbol is not in the map, or that is not 4 bytes wide, or has no named target, is
masked as before and limited by `--max-masked`. Names are the compiler's own (`_printf`, `@g$qv`, `?f@@YAXXZ`).

A map is refused when it names a symbol twice, spells an address in any form but `0x` and one to eight hex digits (no decimal,
octal, binary, sign or separator), uses address 0, or places a name outside every section of the target (the gate reads the
section table before it compiles). An entry in the map wins over an address spelled in the same name.
In a project config the map is `work.symbols` (a bare file name in `.reddington`); the config pins no digest of it. The worker,
the agent bridge and the trusted verifier take the file with `--symbols`, check it against the SHA-256 the coordinator serves for
it in the signed manifest, and fill `{symbols}` and `{symbols_sha256}` in the pinned verify command. The digest always comes
from the verified manifest, never from the config or the caller.

## Data tables

A reference into the module's own initialised data that is not a string (a Borland exception-frame table is the usual case) is
compared by content, not masked. The extent is the object's own: from the referenced offset to the end of that data segment,
never from source text. At most 4096 bytes of it may lie in the target's file (more is `DIFFERENT`, not cut short). Bytes in the
section's zero-filled tail do not count, because each is only checked to be zero.

- The address the code loads must lie in a section of the target that holds data and is not code, and the whole extent must lie
  inside that section in memory; otherwise the verdict is `DIFFERENT`. A segment that supplies no bytes (a COFF `.bss`, or a
  Borland `_BSS` with no data record) stays masked.
- The part of the extent the file holds is compared byte for byte. The part in the section's zero-filled tail, the bytes the
  loader fills with zeros (where TLINK32 puts `_BSS`), must be zero in the object, with no fixup and no linker-filled byte over
  it; anything else is `DIFFERENT`. Borland C++ writes its uninitialised statics as a data record of zeros (an `LIDATA` into
  `_BSS`), so this is how a function that uses one is checked.
- Literal bytes must equal the target's. A fixup inside the extent is resolved by the usual rules: a named symbol through the
  symbol map (a type descriptor such as `@$xt$3Tab` is named like any other symbol), and a pointer into the same data segment
  against the segment's place in the target, which is the loaded address minus the offset. A fixup the gate cannot resolve is
  counted as masked, so `--max-masked 0` fails until the symbol map supplies it. A relative fixup or a pointer to another
  segment is masked too.
- A pointer into the same segment is followed to its own extent, two levels deep (the table the code loads, and what its
  pointers lead to). A pointer at the second level is checked as a value but its target is not walked, so bytes reachable only
  through a third level are not compared.
- Two references that put the same data segment at different addresses are `DIFFERENT`.
- The `SAME` line gains `N data-table bytes checked` (literal bytes and resolved pointers compared), and, for the zero-filled
  part, `N zero-filled bytes checked (segment _BSS at 0x...)`. Zeros pin no address: one zero reference would pass at any
  address in the tail. The line therefore prints the base the code put the segment at, and `regress` requires every `SAME`
  function of one source to agree on it: when two put the same segment at different addresses, all of that source's `SAME`
  functions that use the segment become `DIFFERENT` (`the functions of SOURCE put segment _BSS at 2 different addresses`). A
  source with a single such function is checked by nothing more than its zeros.

## Inline functions the object defines

A Borland object holds, besides the module's own code, one communal segment for each inline function and record the compiler
wrote for the file: a constructor or destructor written inline, a virtual table, a type descriptor (`@$xt$3Tab`). The linker keeps
one copy. A call or pointer to such a symbol that resolves to the right address used to pass whatever the symbol's own bytes were,
so a source could name a class differently from the original (the name sits in the type descriptor) and still pass.

When a fixup resolves to the expected address and the object itself defines that symbol, the gate also compares the symbol's
bytes with the target at that address. This applies to a fixup in the function's own code and to a pointer inside a data table
it checks (a Borland exception table points to its type descriptors):

- Literal bytes must be equal. The first difference is `DIFFERENT`, and the line names the address, the symbol and the byte
  offset (`the code it uses at 0x00401100 (@$xt$3Tab) differs from the target at byte 12`), never the target's bytes.
- A fixup inside it is resolved through the symbol map and must hold the expected value. One the gate cannot resolve counts as
  masked, so `--max-masked 0` fails until the symbol map supplies it, and the masked-bytes line names the first such symbol and
  the inline function that uses it.
- An absolute pointer from inline code into the module's own code segment (a type descriptor holds the address of the class's
  destructor) is checked too: the function under test fixes where that segment sits in the target, its address minus its
  offset, so the pointer must hold that base plus the offset the object stores. A pointer to another place is `DIFFERENT`
  (`points into the module's segment _TEXT at an address that differs from the target at byte 40`). This needs the rest of the
  file to lay out as the original's did: a destructor at another offset is a difference, not a pass. A relative fixup, or one
  into a segment the function does not fix, stays masked. When the pointer differs from that layout but the object has a
  public at that offset of its code segment, and the symbol map places that name where the program points, it passes: the
  name says which function is meant.
- The inline symbols it names are followed, each once, however deep the chain goes. More than 8192 bytes of inline code for one
  function is `DIFFERENT` (refused, not cut short).
- A symbol the object does not define (a function in another module) is still checked by its address only, and so is one
  reached only through a reference the gate masks (a table in the BSS, a pointer it cannot place).
- The `SAME` line gains `N inline functions the compiler wrote (M bytes) equal the target`.

A symbol map entry named `source|symbol` (`src/a.cpp|_$E1`) holds only for functions of that source and wins there over
the plain name. It is for names the compiler numbers afresh in every file, such as its static initialiser routines. The
source is written as the function list gives it, and the rule holds for 16-bit targets too. The entry is a symbol map
entry like any other: its address is checked against the sections of the target, and a function of another source never
sees it.

## Include directories, whole-file modules and code behind a function

- `--include-dir DIR` (repeatable) adds a header directory to the compile, before the compiler's own. It must be a relative path
  inside the tree, an existing directory, with no whitespace, wildcards, quotes, `;` or `:`.
- A source that holds several functions (one header line `// 0x0044081d MATCH ...` per function, in address order) is a
  whole-file module. When a list entry has no `symbol` and its name is not in the object, the gate takes the object's function at
  the same position as the entry's header line, and only when the object defines exactly as many functions as the source has
  headers; otherwise it is refused and says both counts.
- `behind=N` on a function's header line (1 to 4096) says the compiler's symbol holds N bytes of the file's own unnamed code after
  the function (the static init and exit code it writes for global objects). The compiled extent must then be size + N, and all
  of it is compared with the target; the `SAME` line says `N bytes behind the function ... equal the target`. Without it, a longer
  symbol is a size difference, as before, and the reason says which token would declare it
  (`... if the 62 extra bytes are the file's own static init and exit code, declare behind=62 on the header line`).

## Member functions

The function list names every function `fn_XXXXXXXX`, and a source names its function that way. A destructor or a constructor cannot:
the compiler names it after its class (`@Owner@$bdtr$qv`). When the list entry's symbol is spelled `fn_` and eight hex digits and the
object has no function of that name, the gate takes the object's only code function. The code functions are the public functions in
the module's code segment (inline functions are not among them). An object with none, or with two or more (a source that defines a
helper next to the function), is refused and the verdict says how many code functions it defines. The named function wins when it is
there. Nothing else changes: the chosen function must equal the original at the address, with the size and `ret` rules, and any other
symbol that is not found is still not found. `tools/symbols_list.py` in a project follows the same rule.

## Names that carry an address

With `--symbols-from-names`, a fixup target whose name contains `fn_` or `g_` followed by exactly eight hex digits is
resolved to that address, as if the symbol map listed it. A project can name every extern after the address it
claims (`fn_0043f799`, `g_00494af4`), so the gate checks that claim against the original bytes. Borland decorates the
names, and the compiler's own spellings are matched: `@fn_0043f799$qv` for a function, `_g_00494af4` for a global,
`@S@fn_00433706$qv` for a member. Visual C++ decorates the special members of a class named after an address as `??0fn_00444f55@@QAE@XZ` (constructor, `??1` destructor,
`??2` operator new, `??3` operator delete, `??_G` and the like), and the gate reads the address from those too. A name part counts only when it stands alone: `xfn_0043f799`, `fn_0043f79` (seven
digits), `fn_0043f7999` (nine) and a name that spells two different addresses stay unresolved and are masked like any
other unmapped symbol. Two more Visual C++ spellings are read. A member function named after an address,
`?fn_00401000@Class@@QAEXXZ`, resolves to its own address even when a class name after it spells another
(`?fn_00401000@fn_00402000@@QAEXXZ`), because the parts after the first `@` are scopes; it stays unresolved when the
signature after `@@` holds another address. The virtual table of a class named after its table, `??_7vt_00403000@@6B@`,
resolves to that address; the table of one of several bases (`??_7vt_00403000@@6BBase@@@`) does not, so the symbol map
names it. An entry in `--symbols` wins over a name. The option is off by default, and the `SAME` line format
does not change (`SAME 6 bytes at 0x0044081d (resolved 1, masked 0)`).

## Names of import thunks

A linker may call an import through a jump of its own (`jmp dword ptr [slot]`), so the object names the function and not
its table slot. With `--symbols-from-names`, such a name (with or without a leading underscore) resolves to the jump
through that import's slot. A name with two such jumps, in one DLL or two, is left unresolved.

## Suggested symbols

With `--suggest-symbols`, a single run that does not end in `SAME` prints, after its verdict line, one line for each name
the symbol map lacks that a reference to it in the compared bytes reaches:

```text
SUGGEST _printf 0x004043ac
SUGGEST-CONFLICT ?g@@YAXXZ: the references disagree about its address
```

The address is what the target's own bytes hold at that reference, less what the compiler left in the object. It is only a
proposal: if the source calls the wrong function, the address is that of the wrong function. A person checks that the
address is the routine or object the name means, and then adds the entry to the symbol map. The option never resolves a
name and never changes a verdict, the exit code or the `DIFFERENT` line; a name seen at two addresses is printed as a
conflict. It covers 32-bit targets only.

## Rules for the text

`reddington x86gate lint --addresses 0x410000-0x4e0000 [ROOT]` reads every file under `src/` and `include/`, every file
they include from the project, and `config/link_names.txt`. It needs no program and no compiler. It refuses inline
assembly and emitted bytes, registers used by name, `#pragma`s that change the compiler, arrays that look like machine
code, data called as a function, numbers inside `--addresses`, switches in `flags=` that are not for code, and includes
from outside the project: a file that an `#include` reaches outside the project's folder, directly or through a link,
is refused and not read. The switches allowed in `flags=` are those the gate allows the project's compiler, named by
`compiler` in `.reddington/scaffold.toml` or by `--compiler`; with neither they are Borland's. With `tables/vtables.csv` it checks each virtual table
slot a header names, and with `tables/functions.csv` and `tables/globals.csv` it checks `config/link_names.txt`. Exit 0
pass, 1 fail, 3 bad arguments.

## Linking a Borland program again

`reddington x86gate relink --target EXE --compiler-dir DIR [--runner wine]` links the whole program again with Borland's
own linker, with the compiled sources of `src/` in place of the bytes they claim, and compares every byte. Run it from
the project's folder. The first line is `IDENTICAL`, `DIFF` with the first place that differs, or `SETUP`; exit 0, 1
or 2. Name source files to take only those; everything else is cut out of the original. `--only-src` checks the sources
without linking (`SOURCE-OK`), `--none` links with no source to check the link itself, `--from-library` takes the run-time
library from the compiler's `LIB` folder, `--out DIR` (default `build/relink`) holds the objects, the map and the new
program.

A source takes part when it has a line `// 0xADDRESS MATCH flags=... [size=N]` above each finished function. It is first
held to the rules for the text, then compiled as the gate compiles it, then each claimed function and all data it points
to is compared at its address. A file that fails is reported and left out. Names resolve as the source spells them:
`fn_ADDRESS` and `g_ADDRESS`, the claimed functions, and `config/link_names.txt` and `config/library_names.txt`. A name
with no known address is read from the program, listed in `build/open_names.txt` and reported as not proven.

The facts about one program are in `.reddington/relink.toml`. Each area is one part of the image that came from objects,
in address order:

```toml
image = "widget.exe"            # the name in the export table
def = "NAME WIDGET"             # the module definition file
link_time = 0x22216000          # DOS date and time of the original link (1997-01-01 12:00:00)
resource_time = 0x32ca51c0      # the same moment, in seconds since 1970
default_flags = "-3 -r- -O1 -Ov"

[areas]
code  = { start = 0x401000, end = 0x420000 }
data  = { start = 0x430000, end = 0x438000 }
init  = { start = 0x438000, end = 0x438100 }
exit  = { start = 0x438100, end = 0x438200 }
const = { start = 0x438200, end = 0x438300 }
bss   = { start = 0x438300, end = 0x43a000 }

[thunks]                        # the import jumps the linker makes
start = 0x420000
end = 0x420600

[export]
name = "__GetExceptDLLinfo"
address = 0x401060

[import_names]                  # imports whose object name differs
wsprintfA = "_wsprintfA"

[library]                       # only for --from-library
startup = "C0W32.OBJ"
file = "CW32.LIB"
startup_names = ["__acrtused", "__GetExceptDLLinfo", "__TLS_index", "__TLS_index4", "___isGUI", "___isDLL", "__hInstance"]
patch = [{ module = "thing.cpp", old = "010203", new = "030201" }]

[library.own]                   # what is left for the program's own files in each area
code  = { start = 0x401080, end = 0x418000 }
data  = { start = 0x430080, end = 0x436000 }
init  = { start = 0x438000, end = 0x4380c0 }
exit  = { start = 0x438100, end = 0x4381c0 }
const = { start = 0x438200, end = 0x438200 }
bss   = { start = 0x438300, end = 0x439000 }
```

The link time, the subsystem version and the resource folder times are written into the new program after the link. It
ports `tools/relink.py`; that script's `--selftest` is not ported.

## Classes and virtual tables of a Borland program

`reddington x86gate tables --target EXE` reads the type records and virtual tables that Borland C++ 4.x writes into a
program and writes `tables/classes.csv` and `tables/vtables.csv` (`--out` for another folder). `--check` writes nothing
and exits 1 when the files differ. Exit 2 when the program cannot be read this way.

## Which switches the program was built with

`reddington x86gate switches --target EXE --compiler-dir DIR PROBES.cpp [SET...]` checks every function of a probe file
under each switch set and prints one row a set. A probe file is a source in which each function stands under a header
line with its address and size (`// 0x00401000 MATCH size=24`). Without sets, a list of Borland switch sets is tried.
Quote each set: `"-3 -r- -O1 -Ov"`. Exit 0 when the first set reproduces all of them, 1 when it does not.

## Reading one function

`reddington-x86gate disasm ADDRESS SIZE [EXE]` prints the instructions of SIZE bytes at ADDRESS in Intel syntax, one a
line: address, bytes, instruction. EXE may be given with `--target` instead. Exit 1 when the program cannot be read or
does not hold those bytes. The listing is for reading while you work: never commit it. It needs no other tool. It ports
`tools/disasm.py`; the two have not been compared on a real program.

## Writing the symbol file

`reddington-x86gate symbols --target EXE --compiler-dir DIR` writes `.reddington/symbols.toml` (`--out`) from the
sources under `--src`: every header that declares `size=` and switches, `MATCH` or `OPEN`. Each function is checked with no
symbol file, unknown names masked. A function whose own bytes differ is reported and
gives nothing; so is one whose references place one name at two addresses. Otherwise the address the target implies for
each unknown name is given back to the gate, again while new names appear (names inside the records and inline functions
the compiler wrote); a record that differs from the target ends that walk and keeps the names found before it.
The walk is the gate's own. For this command it also gives the names the program places by itself (imports and their
thunks), the callee of a direct call into the same file, and the function a virtual table or a catch handler points
into. Pass `--symbols-from-names` when the project's sources spell addresses in their names.
A name that two functions place at two addresses is reported and left out. Exit 0 when nothing was skipped or left
out, 1 otherwise (the file is still written). `--jobs` sets how many functions are checked at once.

`reddington-x86gate symbols --verify-format` checks the file as text (names unique and sorted, addresses `0x` and one
to eight hex digits, not zero), needs no program, and prints its SHA-256, the value a project pins with
`--symbols-sha256`. It ports `tools/symbols_list.py`: on one Borland program, with `--symbols-from-names`, it wrote
the project's committed file byte for byte.

## References into the module's own segments

A compiler also writes fixups that name no symbol but a segment of the same object: a `switch` jump table (its entries and the
jump's operand point into `_TEXT`), a `double` or `float` constant (Borland puts it in `_TEXT` right after the function's
`ret`) and a string literal (it points into `_DATA`). The compiler leaves the offset inside that segment in the bytes. The gate
checks two kinds against the target and counts them in the `SAME` line, for example `resolved 7 self-segment references`:

- **Code in the function itself.** The offset lands inside the function, so the target must hold the function's address plus
  the distance from the function's start. A table entry or operand that points elsewhere is a difference, and the line says
  which reference (`self-segment reference at 0x0040100e: ...`). The table and constant bytes themselves are part of the
  function and are compared like any other byte.
- **Another function of the same code segment.** The offset is outside the function, such as the address of a neighbouring
  function stored in a table. When a public symbol of the object starts exactly at that offset and the symbol map places it
  (by an explicit entry or by a name that spells the address), the target must hold that address. If the map places
  more than one public at that offset, one of them must agree. A different address is a difference. An offset that no public
  starts at, or that the map does not place, stays masked as before; the check is stricter than the old masking and never looser.
- **A direct call to another function of the same code segment.** The call must be a call instruction when the function is
  decoded from its start. The compiler may write such a call with no fixup, so its
  displacement is the one the object's layout gives, which is the target's only when every function between the two is in
  the file. When the four bytes differ, the call is to a public that starts at the object's callee offset, and the symbol map
  places that public, the gate accepts the bytes if the target calls exactly that address. Any other difference stays a
  difference. A callee the map does not place keeps the old verdict (`DIFFERENT`).
- **A string literal.** The offset starts a string of printable text that ends in a NUL, all supplied by the object. The target
  must hold the same bytes at the address the function uses. A string that differs, or an address outside the image, is a
  difference. The line never prints the target's bytes.

- **Exception code (Visual C++).** A function with an exception frame pushes the address of its handler, which the object keeps
  in `.text$x` after the function's unwind funclets. The gate compares the rest of that segment with the target at the address
  the function uses: the bytes, a call or jump to a symbol the map places (it must land on it), the table the handler loads
  (by content, as a data table is), and the unwind funclets that table names, which must sit where the handler's own base puts
  them. A byte that differs, a base the references do not agree on, or a handler that is not there is a difference and the
  line says where. A call to a symbol the map does not place (the run-time library's frame handler, `operator delete`) stays
  masked, so `--max-masked 0` fails until the project's symbol map holds it. The bytes it checks count as data-table bytes.
  A `SAME` with nothing masked also proves the pieces it compared: each unwind funclet the table names and the handler, from
  where a reference puts it to where the next one does, are listed in the verdict like the inline functions of a Borland file
  and `regress --inline-csv` writes them to `tables/inline.csv` (`name` is `.text$x+<offset>`, `via` the function that proved
  them). A piece that is a function of the project's table counts as matched when its size is the table's, which is how a
  function matched with its parent is counted (see `docs/X86.md`, "Functions matched with their parent").

Everything else stays masked and counts against `--max-masked`: a reference to the BSS or to initialised data that is not a
string, to other code of the module (but see exception code above), past the end of the function, to an empty string or one that is not text, any relative
reference, and any that is not 4 bytes wide. So a function that uses a static variable or an initialised table must name it as
an address-named extern (`g_XXXXXXXX`), as the packet rules say.

Known weakness: the same text found anywhere in the target matches, even at an address other than the original's. Whether the
data segment is laid out the same way is the business of the link and stitch steps, not of this check. Only OMF objects
(Borland) carry this information; `coff` fixups are unchanged. `stitch` and `Patch` still leave such references unresolved.

The ret rule for open functions (see above) is relaxed in one case: the bytes after the last ret may be a constant that the
function's own code refers to, with up to three zero bytes of alignment between them.

## Functions whose blocks were moved

Some programs were rearranged after linking: a tool that knew which code runs often moved the rarely used basic blocks of
each function to another part of the image. The passes of Visual C++ 5.0 and 6.0 are such programs. The compiler never wrote
those functions in that order, so they can never be `SAME`.

With `--moved-blocks`, a function that is not `SAME` is compared a second time. The gate walks the object's function and the
target's from their entries at once and pairs their instructions one to one. It prints `SAME-MOVED` when they run the same
instructions, and the first difference otherwise.

What may differ is only what moving a block changes:

- an unconditional jump inside the function may be missing or added, on either side;
- a conditional jump may be inverted, with its two successors exchanged;
- the length and displacement of a jump inside the function, and the entries of a jump table, follow from the pairing.

Everything else has to be equal:

- every other instruction, byte for byte, with every fixup resolved. Nothing is masked, whatever `--max-masked` says;
- a jump out of the function goes to the same function (its short or long form does not matter);
- each entry of a jump table leads to code that is itself paired, and the byte table that selects the entry is equal;
- an instruction has one counterpart, and code in the object that the walk does not reach is a difference, unless it is
  padding or an unused jump.

`SAME-MOVED` is weaker than `SAME`: it says nothing about where the blocks lie. It has its own word, its own count in the
summary (`same_moved` in the JSON report) and never sets `Same`, so nothing that asks for `SAME` accepts it. The option
is a flag only, and a run without it prints what it always did.

A `SAME-MOVED` function exits 4 in a single run. In `regress` it makes the exit code 4 (when nothing worse happened),
unless `--expect-moved FILE` lists it. The file names each such function of the list with its address:

```toml
[[moved]]
name = "c2_00401000"
address = "0x00401000"
```

An entry that names no function of the list, gives another address, or appears twice is a bad argument (exit 3), and
`--expect-moved` needs `--moved-blocks`. The summary line then reads `N SAME-MOVED (K expected),` and the JSON summary
counts the others as `same_moved_unexpected`.

A target whose function starts with an unconditional jump is not followed: a source would otherwise be `SAME-MOVED` at
every address that jumps to its function. A tail jump of the object at its entry is still compared with the target's.

Known limits, all on the strict side: a call without a relocation, a reference to zero-filled data, and a conditional jump
that the tool pointed straight at another function are reported as differences. So are a reference into the function's own
code that no jump table uses, a pointer from data or inline code to any place in the function but its entry, a tail jump
whose fixup adds anything to the symbol (it is compared byte for byte instead), and a jump or loop with an operand-size or
address-size prefix. 16-bit programs are not supported.

The size in the function list is the target's part of the function at its address. Each of those bytes must be part of an
instruction or table the walk compared, part of a jump it followed, or nop or int3 padding after the last such byte;
anything else is target code the walk never reached, and a difference. The blocks the tool moved elsewhere lie outside that
size and are compared all the same, so the line's byte count can be larger than the size. How many real functions this
refuses has not been measured.

## Allowed switches

The switches are an allow list, not a deny list: a switch not matching it is refused with exit 3 and the compiler never runs.
The list holds the code-generation switches only.

- Borland (`BCC32`): `-3 -4 -5`; `-O`, `-O1`, `-O2`, `-Od`, `-Ox`, `-Os`, `-Ot` and `-O<letter>` or `-O-<letter>` for
  `a b c e g i l m p v z I W S`; `-r -r- -rd`; `-k -k-`; `-x -x- -xp -xd`; `-RT -RT-`; `-p -pr -pc -ps`; `-a -a1 -a2 -a4 -a8`
  (and `-a-`); `-K -K2 -K-`; `-d -b -u -N -C -A -Z` (each also with a trailing `-`); `-f -ff -fp -f87 -f287` (and `-f-`
  forms); `-v- -vi -vi-`; `-V`, `-V<char>`; `-Jg`; and warnings `-w`, `-w-`, `-wxxx`, `-w-xxx`.
- Left out on purpose: `-I -L -D -U` (paths and macros), `-B -E -T` (assembler), `-S -P -H` (assembly output, forced mode,
  pre-compiled headers), `-o -n -e -l` (file names, linker), `-M -R` (map and browser files), `-W -tW` (target type), `-g -j`,
  `-v` (debug information) and `@file` (response file).
- MSVC (`cl`): `/O1 /O2 /Od /Ox /Os /Ot /Oy /Ob0-2 /Og /Oi`, `/G3`-`/G6 /GB /Gd /Gr /Gz /Gy /GF /GR /GX /Gs`, `/ML /MT /MD`,
  `/W0`-`/W4 /w`, `/Za /Ze /Zp[n]`, `/EHs /EHsc`, `/arch:xxx`; with `/` or `-` as the prefix.

The function list or `.reddington/flags` can therefore choose how to compile but not where to write, what to include, what
to define or which assembler to run. The gate adds `-c`, `-I<dir>/INCLUDE` and `-o<obj>` itself.

## Wine

With `--runner wine` the gate writes every path the Windows compiler sees in Windows form, the way the kit's `bcwine` does:
an absolute Unix path such as `/opt/bc5/BIN/BCC32.EXE` becomes `Z:\opt\bc5\BIN\BCC32.EXE` (Wine maps the Unix root to
drive `Z:`), a path with a drive keeps it, and every separator is a backslash, so `-I`, `-o` and the source path read
`-IZ:\opt\bc5\INCLUDE`, `-oZ:\tmp\...\out.obj` and `src\f.cpp`. BCC32 does not treat a leading `/` as a switch (it takes
it as a file name), so the conversion is for Wine's sake, not to avoid a switch. The conversion is unit-tested
(`WinePath`); it has not been run on a real Wine.

Wine gives a Windows program the `TMP` and `TEMP` of its prefix (`C:\users\example\Temp`), whatever the gate's environment
says, and a Microsoft `cl` writes its intermediate files there, so compiles that run at once (`--jobs`) in one prefix would
take each other's files (`C1083: Cannot open compiler intermediate file`, or another source's object). With `--runner wine`
the gate therefore does not run the compiler directly: it writes `.x86gate-run.bat` in the compile's scratch directory,
which sets `TMP` and `TEMP` to the compile's own temporary directory (a `Z:\...` path) and then runs the compiler, and wine
runs that file. A batch file rather than `cmd /c "..."`, because wine hands a quote in an argument to `cmd` as `\"`.
Only what the command interpreter acts on is quoted in an argument (a space or tab, an empty word, `& | < > ^`); a
comma, semicolon, `=`, parenthesis, `@` or `!` stays bare (also at the start of an argument: under wine's `cmd` a word
that starts with `,`, `;` or `=` reached the program unchanged), so a tool that reads its own command line (the
assembler's `src.asm,out.obj;`) sees what it saw before. The program's own name is also quoted for those characters,
because the interpreter does not start a program whose name holds one. `%` is doubled. Refused, with an error that names
the cause: a quote (it reaches the program, but it flips the interpreter's idea of what is quoted, so a later `&` would
run as a command), a control character below 0x20 other than a tab (a line break and NUL split a line, and the Windows
interpreter ends a file at 0x1A; a tab inside quotes reached the program unchanged), a character outside ASCII (the
batch file is read in the OEM code page, so a UTF-8 path would reach the program as other characters, and `chcp 65001`
does not change that under wine's `cmd`; this covers every path on the line and the temporary directory, so under
`--runner wine` the compiler, the sources, the include directories and the work directory must all have ASCII paths),
and a command line over 8190 characters (the interpreter cuts a line at 8191
and runs the rest as a command). A program that does not exist, or is a directory, is reported by name before the batch
file is written. A scratch directory whose path holds a space is passed to wine as one argument and started. A
recompiled program is run from the batch file as well, with `TMP` and `TEMP` set to the `Z:` form of its temporary
directory, not the `D:` form a native build maps (wine ignores the host `TMP` in either form). Limit: no recompiled
Windows build was available to run, so that such a build writes to `TMP` is assumed from the original compilers, and the
batch file around it was tested with stubs only.

Planned, not built: the gate's native runner would run Anachron-R `-r` programs on every OS, and `--runner wine` would remain
as a fallback for a compiler without a `-r` build and as the server's cross-check of the original compiler. See
[x86 projects](X86.md#planned-native-compilers-and-the-wine-cross-check-not-built). The runner is already outside the
hashed config (hash version 2; see [the config schema](config-schema.md#canonical-bytes-config-hash-and-project-id)).

## Trust boundary

A patch is written into the same scratch tree the gate runs in. The gate therefore treats everything in the tree as
contributor-controlled, except what the verifier pins or places outside it:

- Pass `--functions` and `--symbols` as paths outside the patched tree and add `--strict-paths`, which refuses a list or map
  that lies inside the working directory, whether it is written there or only reaches there through a link (a link in the tree that points out is still refused, because a patch can repoint it). The scratch copy of either file is then never read.
- Pass `--functions-sha256` and `--symbols-sha256` with the digests the coordinator serves for the lists in its signed manifest
  (a run's verify command gets them as `{functions_sha256}` and `{symbols_sha256}`; the project config pins none). The gate
  hashes the bytes it is about to use and refuses a mismatch (exit 3), so a patch that replaces the list (for example to change
  a size) is caught even if the verifier forgets `--strict-paths`. Run by hand, offline, the gate takes whatever digest the
  flags give.
- `.reddington/flags` is read from the tree on purpose (the `flags` generator writes it), but every switch in it must be on
  the allow list.
- The gate cannot tell which files a patch changed (it has no baseline); the verifier decides which paths a patch may write
  and the gate scans all of the tree's sources and headers regardless.

## `regress`: check a whole list

```
reddington-x86gate regress --target T --functions list.toml --compiler-dir D \
                   [--symbols FILE] [--symbols-from-names] [--max-masked N] [--jobs N] [--json]
```

`regress` runs the single-function check for every entry of the list, each with its own scratch directory and under the same
refusals, pins (`--functions-sha256`, `--symbols-sha256`) and `--strict-paths` as a single check. The switches come from the
list; `.reddington/flags` applies to the single-function mode only. It prints one line per function in list order,

```
ww_0044081d 0x0044081d 6 SAME 6 bytes at 0x0044081d (resolved 1, masked 0)
```

A `DIFFERENT` line ends with the function's
`; DISTANCE order=N size=N slots=N regs_local=N regs_eval=N bytes=N`,
the same counts single-function mode prints, so a whole list is scored in one run. An offset from `esp` is counted
under `slots` and not under `order`, as a frame local's is, and the size of the frame only under `size` and `bytes`, so
one local more in code without a frame pointer does not make every line differ. Padding behind the candidate is not
measured, and jump tables and their index tables are read as data. `--json` gives it as `distance`
(empty for any other verdict) and keeps it out of `detail`. It also gives the same function's `lanes`: a count each for
`order`, `size`, `slots`, `regs_local`, `regs_eval`, `bytes` (inside aligned instructions, unlike the `bytes` of
`distance`), `references`, `data`, `body`, `masked`, `no_ret` and `bases`, with no total. The gate table (`--csv`)
carries no distance.

and a summary:

```
130 functions: 130 SAME, 0 DIFFERENT, 0 refused, 0 compile failed, 63 resolved references, 0 masked
```

A function that could not be checked at all (its address is outside the file data, its source is missing) prints
`ERROR ...` and adds ` N errors,` to the summary. `--jobs` (default 2) is how many functions are checked at once; a larger
number is cut to 4, and a number below 1 is a bad argument. Exit codes, highest first: `3` any error or bad arguments, `2` any
compile failure or refused source, `1` any DIFFERENT, `4` any SAME-MOVED that `--expect-moved` does not list, `0` every
function SAME or an expected SAME-MOVED. A forbidden file anywhere in the tree refuses
every function, as it does in a single check.

A compile that exits with success while a process it started still holds its output (under wine, on a loaded host, a
wine process can) is waited for 2 seconds and then counted as run: its object is checked as for any compile, so one
that wrote none still fails. A compile that is stopped still fails. When any compile of the run ended so, regress writes
`NOTE N compiles exited with success while a process they started still held the output; each was counted as run and
its object checked` to standard error.

`--json` prints one JSON document instead of the lines: `functions` (each with `name`, `address`, `size`, `verdict`
(`SAME`, `DIFFERENT`, `REFUSED`, `COMPILE-FAILED`, `ERROR`, and with `--moved-blocks` `SAME-MOVED`), `resolved`, `masked`,
`first_diff` (the position inside the function of the first difference, or null) and `detail`), `summary` (the counts;
`same_moved` and `same_moved_unexpected` appear only when they are not 0) and `exit_code`. The order of the keys is
fixed. It holds names, addresses, sizes, verdicts, counts and positions, never target bytes.

### The score table

`search` and landing rank a `DIFFERENT` function by the six fields of its DISTANCE, in their order. `regress --scores
tables/scores.csv` also records what is wrong with each function, lane by lane, and each lane weighs points. A page
shows the points of each lane and their total; nothing is ranked by the total.

| Column | One wrong | Points |
|---|---|---|
| `order` | an instruction only one side has (a different one in the same place counts twice) | 100 |
| `size` | a byte of difference in length | 20 |
| `slots` | a local or parameter at another place in the frame | 10 |
| `regs_local` | an aligned instruction with another register that keeps a local | 5 |
| `regs_eval` | an aligned instruction with another register of an expression | 3 |
| `aligned_bytes` | a differing byte that no fixup covers, inside an aligned instruction or after the last one | 1 |
| `references` | a reference to something other than what the program refers to | 1 |
| `data` | a data table that differs | 1 |
| `body` | a function the compiler wrote that differs | 1 |
| `masked` | a masked byte over the limit | 1 |
| `no_ret` | no `ret` at the end of a function shorter than its gap | 1 |
| `bases` | functions of one source put a zero-filled segment at different addresses | 1 |

`inserted`, `deleted` and `moved` are parts of `order`: instructions only the candidate has, only the target has, and
the same masked instruction missing in one place and extra in another. `bytes` is the count the ranking uses, over every
position. A `DIFFERENT` function never totals 0.

A row holds a hash of the source it was compiled from, and `asm.csv` beside the table says whether the target's bytes
of each assembly source show that a person wrote them. A function that did not compile, was refused or was not found
has no row, and neither does a `SAME-MOVED` one. A run replaces the rows of the functions it looked at and keeps the others. `function-list --open --write
--out FILE` lists the `OPEN` functions, so that `regress` can score them. The tables hold names and figures only.

## `stitch`: write the compiled bytes into a copy of the image

```
reddington-x86gate stitch --target T --functions list.toml --compiler-dir D \
                   [--symbols FILE] [--symbols-from-names] --out stitched.exe [--report FILE] [--from-zero]
```

`stitch` compiles every function of the list as the gate does, and writes the bytes the linker would write (the compiler's
bytes with every fixup replaced by the value computed from the symbol map or the name-encoded address, the same value the
comparison uses) into a copy of the target at the function's address. The address is mapped to a file offset through the PE
section table. Bytes outside the functions stay exactly as in the original. Alignment padding that the compiler wrote
behind a function is cut as the gate cuts it. Per function:

- `STITCHED`: its bytes were written.
- `SKIPPED`: a fixup is unresolved (not in the map, not 4 bytes wide, or no name). The original bytes stay, and the reason
  names the fixup. A skip is not an error.
- `REFUSED`: it did not compile or was refused (exit 2), its compiled size is not the declared size or it is not in the
  object (exit 1), or its address is not inside the file data of one section (exit 3). The original bytes stay.

Two functions whose ranges overlap are refused for the whole run (exit 3). The report ends with the counts and the proof line:

```
functions stitched: 30
bytes stitched: 612
functions skipped: 2
functions refused: 0
stitched image equals the original: yes, 0 differing bytes
```

When every stitched function is a verified match, the image equals the original, so `no` (exit 1) means a function that
compiles to other bytes, or a bug. `--from-zero` starts from an image whose function ranges are zero-filled instead of a copy,
so equality shows that the compiled bytes alone reproduce the stitched ranges and not that the original was already there. A
skipped or refused function is restored from the original after stitching, so it neither helps nor hurts that proof. The
output file is written even when the answer is `no`, so it can be inspected; `--report FILE` also saves the report. `--out`
may not be the same file as `--target` (exit 3, nothing is compiled): the original is never overwritten. The report names
positions and counts and never prints target bytes. Exit codes, highest first: `3`, `2`, `1` (a different function or an image
that does not equal the original), `0`.

## `draft`: write a first source from the machine code

`draft` reads every function of the table that the function list does not hold and writes it as plain C, so that `search`
has something to start from. Both together match functions without a person or a model:

```sh
reddington-x86gate draft --target <exe> --table tables/functions.csv --functions .reddington/functions.toml \
  --flags "/O2" --out drafts
cd drafts
reddington-x86gate search --functions functions.toml --out found ...
```

It follows the function's jumps, blocks that a tool moved away included, and works out what each register and stack slot
holds. A value that meets another at a join becomes a variable, a value used as an address becomes a pointer to a structure
with the members the code reads, and a global, a function or an import is named by its address or its import name. It knows
how the program's functions are called: arguments on the stack, an object in `ecx`, and with `/Gr` in `--flags` arguments in
`ecx` and `edx`. It also reads what the compiler makes of a `switch`, a division by a constant power of two, a division by another constant (the multiply by its reciprocal, the shift and the
sign, kept only when the multiplier is the compiler's own for the divisor it names), a truth value,
`strlen`, `strcpy`, `memcpy` and `memset`.

- **Blocks that are listed as functions.** Where a tool moved blocks away, a disassembler lists some of them as functions of their own.
  `draft` leaves out an address that nothing calls and nothing holds, that jumps lead to, and that goes on with another
  function's work: a conditional jump leads to it, or it reads a register no caller fills, or takes off the stack what it did
  not put there. `refused.csv` calls it `a block of another function`. `search` and `port` treat such an address as part
  of the function that jumps to it. A called address that the table lacks is taken for a function.
- **Imported C++ members.** A call through the import table to a public, non-virtual member that is exported under its
  Microsoft C++ name (`?Add@CThing@@QAEHH@Z`) is written as a call on its object: the class is declared
  `class __declspec(dllimport) CThing { public: int Add(int); };` and the call is `((class CThing *)p1)->Add(3)`. Only
  members with a plain class name and parameters and a result of the basic types, pointers and references are read; any
  other imported name is called as a free function, as before. A function that calls a member while `ecx` is as it
  came is drafted as a method that passes its own object on. A member called with more arguments than the function pushed
  makes it refused.
- **Unwind funclets.** A Visual C++ program's exception data names the cleanup funclets of each function, and the compiler
  writes a funclet as part of its function, so no source of its own compiles to it. `draft` reads that data (the same chain
  as `open --find-parents`) and leaves out a function it proves to be a funclet. `refused.csv` calls it
  `an unwind funclet of 0x<parent>`. A function whose chain the data does not complete, or that ends at several
  functions, is drafted as before, and so is every function of a program without that data.
- **A draft is a guess.** Names, and types that the code does not show, are invented. What cannot be told for certain is said
  approximately, because a wrong draft costs a few compiles: only the gate accepts a source.
- **Output.** `src/` holds several drafts of a function: with and without a returned value, with a value read twice or
  kept, and with ifs and loops or with gotos. Of the structured forms two keep the ways of an `if` in the order the machine
  code has them (the code a branch jumps over is the body, what it jumps to is the `else`): one as it stands, one that also
  joins a tail two ways end with (`if (c) { a; L: t; return; } b; goto L;` becomes
  `if (!c) { b; } else { a; } t; return;`), because some compilers write an `if` in just that order. A draft that equals
  an earlier one is dropped. `functions.toml` lists them, several entries to an address, as `search` takes them. `refused.csv` says for each function it could not draft what stopped it.
- **Not read yet:** floating point, a jump or call into the middle of another function, 16-bit programs, and `--flags` beyond
  one set: run it once per set.
- Drafts come from the program's code. Whether they may be published is for the project to decide, as for any decompiler's output;
  what `search` accepts is a source that a person can read and change.

## `search`: find the spelling that matches

What an optimising compiler writes depends on how the source says it: the order of two statements, a value kept in a variable
or read twice, an early return or an `else`. A draft with the right meaning is therefore often a few instructions away from
the target. `search` closes that gap without a person or a model. It rewrites a draft, compiles the result, keeps what came
nearer and goes on from there, until the gate says that a spelling is equal.

```sh
reddington-x86gate search --target <exe> --functions drafts.toml --compiler-dir <dir> --compiler msvc-6.0-8168 \
  --table tables/functions.csv --symbols .reddington/symbols.toml --out found
```

- **Input.** A function list whose sources are the drafts. Several entries with one address are drafts of the same function.
  A draft holds one function in plain C or C++ (`internal/csrc`); one that is not understood is `REFUSED`, with
  the line. `--table` names further function starts, so that a jump to another function is not followed.
- **Held addresses.** `--hold LOW-HIGH`, repeatable, leaves the functions from hexadecimal address LOW up to, not
  including, HIGH alone. `rounds` takes it too, and writes nothing at those addresses.
- **A list in another folder.** A source the list names that is not below the current directory is read from the
  folder of the project whose `.reddington` folder holds the list.
- **Further drafts.** `--draft-dir DIR`, repeatable, adds `DIR/NAME.c` as a further draft of the listed function NAME,
  such as one `basedon` wrote. The headers beside them are used by a 16-bit program's search.
- **16-bit programs.** Every draft is measured under its own switches, and only the nearest under each `--also` set.
- **Headers.** A source that includes the project's headers takes `--include-dir DIR` (repeatable, the same rule as
  for the gate). `search` copies those directories into its working folder, reads the type names they declare
  (`class`, `struct`, `union`, `enum`, `typedef`) so that the source parses, and keeps the source's own `#include`
  lines. The parser also reads a static local, an object built with arguments (`T x(a, b);`), `new`, `delete`, a
  number such as `1e-100`, an inline helper in front of the function, and a class with member functions defined in
  it: each is kept as written and no rewrite looks inside it. A directory outside the tree is refused.
- **Output.** `accepted/` holds a source for each function that the whole gate called `SAME` (or `SAME-MOVED`, with
  `--moved-blocks`), simplified as far as it stays equal. `nearest/` holds the nearest spelling of the others, a better start
  for the next attempt. `search.csv` has a row per function. `rewrites.csv` says how often each rewrite was tried, came nearer and
  was kept, which is what the weights in the table of rewrites should follow. The `accepted/` files are candidates like any other: a project
  still verifies them.
- **The verdict is the gate's.** Only `--max-masked 0` is allowed. The rewrites need not keep the draft's meaning, unlike those
  of a ROM project: a function whose every byte and every address equal the target's means what the
  target means.
- **`--keep-meaning`.** For a draft that is kept although it is not equal. The search makes only the rewrites that
  cannot change what the function does (`mirror-cmp`, `compound`, `join-conditions`, `split-condition`, `flip-if`,
  `flip-conditional`, `unwrap-else`, `shift-form`, `regroup`, `conditional-value`, `value-condition`, `sink-case-tail`,
  `lift-case-tail`, `case-exit`, `guard-loop`, `gather-locals`, `pair-local`), in the random search, in the shake and
  under `--depth`. Of the passes that undo what a decompiler writes, only the one that splits joined tests runs. When no equal spelling is found, it takes `x + 0`, `0 + x`, `x - 0`, `x * 1`
  and `0 * 0` out of the nearest spelling, if that spelling is then no further from the target. A `+ 0` on a floating
  point value is not a no-op for `-0.0`; the gate still judges every byte of what is accepted, but a kept draft is not
  proved to mean what the target means.
- **It repeats.** The same drafts, `--seed` and compiler give the same result, unless a compile ran into the time limit.
- **It aims.** Visual C++ says which line each instruction comes from (`/Zd`, which does not change the code). Three changes in four go to
  the statements whose instructions the target does not have, and to their neighbours.
- **It shakes.** Chance passes by many a function that is one certain change away. When it has given up on a function that is
  no further than `--close` from the target, `search` makes every change that the table of rewrites has, one after the other: of
  the nearest spelling first, then of the next ones and of the drafts, so that two and three changes come together too. It ends
  after `--shake` spellings without progress, or when there is no change left to make. A function that ends after a hundred or two
  has nothing left to try: it wants a rewrite that the table does not have.
- **It can try everything in order instead.** `--depth N` makes every change, and every combination of up to N of them, on each
  draft in place of the random search, and gives the same result each run. It leaves the random search out, and `--shake` belongs
  to that search, so `--depth` with a `--shake` above 0 is refused, whether the shake is given as the flag or as
  `REDDINGTON_X86GATE_SHAKE` (it has no settings file key). The default shake is not refused, and a shake of 0, from either
  source, is taken.
- **It groups what is left.** `faults.csv` beside `search.csv` lists each difference once, with the addresses that have it, the
  most shared first. The size of a function does not split a group: a difference in length is not part of the fault, and code
  that has the target's instructions and only another length is in the `order` group. The file is written when nothing is left
  too, as its header alone.
- **It says what is left.** The last column of `search.csv` is `order` when all instructions are the target's, `registers` when they
  are but for their registers, and otherwise names the instructions that are missing (`-`) and too many (`+`).
- **It sets names.** A source from another project calls functions by made-up addresses. When its instructions are the target's, the
  addresses that the target has in their places are put in.
- **Bounds.** A function is given up after `--tries` spellings without progress, and not searched at all when its nearest
  draft is further than `--furthest` away; the result line then says `not searched: the nearest draft is N from the target,
  beyond --furthest F`, so it does not read as if spellings had been tried (a search by `--depth` does not use the limit). A compile that takes far longer than the ones before it is stopped and its spellings
  left out: some send an old compiler into an endless loop. It never gets more than 20 seconds, and
  a function with which that happens twelve times is given up.
- **Speed.** With Visual C++ one run of the compiler takes 40 spellings, each in a namespace of its own. Borland's compilers
  have no namespaces, so they get one at a time. A process runs one compile at a time; `--shard i/n` splits the list between
  processes.

The rewrites are the tree forms of [the one table](GENERATORS.md#permute-in-an-x86-project) that `permute` works from too:
`permute` tries every single step of a source in order, `search` puts steps together. A new rewrite in the table serves both.

**Other switches.** Not every file of a program is built alike. `--also SET` names another switch set, and a function is searched
under the set its first drafts come clearly nearest with. The passes of Visual C++ 6.0 are `/O2`, with some files at `/O1`.

**Below its headers.** Visual C++ 5.0 settles a tie between equal choices, such as which of two members to load first, by the number
the function's names got. That number depends on how much was declared before it, so a function alone in a file can come out
otherwise than the same text below `<stdio.h>`. Some choices change with every eighth declaration, others only once there are
fifty. The original files had headers. For such a compiler (`Contexts` in its profile) `search` and `port` therefore try a source
that is equal, or nearly so, below ordinary sets of standard headers, and keep the `#include` lines that make it `SAME`.

The distance counts what only one side has: 3 for each instruction with its registers left out, 1 for each pair of such
neighbours, and a quarter and an eighth for the same with their registers. One value in another register renames many
instructions, so registers weigh little until the rest is right. An address counts as "some address", because which one it must be
is the gate's to check. When the instructions agree, the distance still tells apart where the blocks lie: a sixteenth
for each pair of neighbouring instructions that the target does not have next to each other, at most one half, so that
it never outweighs one instruction that differs. 0 means the same instructions, in the same order, laid out the same
way. The gate's verdict does not use this: it judges the bytes.

Some habits of a compiler are not spellings of a value. Borland writes a jump to the next instruction for a return with
dead code behind it, so when the nearest spelling still differs, `search` tries it with that ending on each return and on
all of them, for Borland only. It then tries the `permute` generator's line rewrites of that spelling, and the same
source under the other switch sets common for the compiler: a function need not be built as its neighbours were.
**A 16-bit target.** `search` also takes a 16-bit Windows program (NE). Each spelling is then gated as a whole: one
compile and one run of the 16-bit gate, as many at a time as there are processors. A spelling the compiler or the gate
refuses is left out, as it is for a 32-bit target. The search asks the compiler for line numbers (`/Zd`, which changes
no code; the gate adds it itself, and a source may not name it), so the rewrites are aimed at the statements whose
instructions differ. A spelling is ranked by its DISTANCE, with the fields weighed in their order
(order, size, slots, regs_local, regs_eval, bytes). The output and the `accepted` and `nearest` folders are as for a
32-bit target, with a header line `// SEG:OFF MATCH|OPEN flags=... size=N`. Before searching, each function's drafts are
compiled as written under its own switches and under each `--also` set; the set they come nearest with is the one
the function is searched under (and the one its header names), and the functions are taken in the order of that
distance, so the ones a search can finish come first. A function whose source cannot be read comes last. The C reader takes `__far`, `__near` and
`__huge` as part of a type and keeps a `static __inline` helper function beside the function as it is written.


## `sweep`: gate, search and keep in one run

```sh
reddington-x86gate sweep --functions .reddington/open.toml --out work/sweep1 [--drafts DIR] [--passes N]
```

`sweep` works every open function of the list that has a source headed `OPEN`. With `--drafts DIR` it works the
functions the drafts in that folder describe: the drafts are gated, the best of them (or the source already kept) is
searched from, and `keep` takes what is better. It searches with `--keep-meaning`; what that leaves unmatched it searches
again with every rewrite, and keeps from that walk only exact matches. It takes the switches of `search`.
A round that writes something is followed by another, up to `--passes`. A new rewrite reaches a whole project in one
command.

What it writes into the project is what `keep` writes, at a floor of a tenth: it takes neither `--add-symbols` nor
`--floor`. With `--symbols-from-names` an address name such as `fn_00401000` is a symbol, as for `search` and `keep`. A file that holds more than one function is
left alone, and the last line counts them. A draft with a line starting `// APPROXIMATED:` is not taken, and `keep`
refuses it too. Comment lines at the head of the source a search started from are carried into what it found. `--out`
is a new folder inside the project; the run's lists, starting sources and search results are left there.

The drafts are kept first, then each function in turn is searched and kept before the next is begun, with a line saying
how far the run is. A run that is stopped keeps what it had written. `keep` writes a few functions at a time in the same
way (with `--add-symbols` it decides them all together), and `score` says each answer on standard error as it comes.

A rewrite that may change meaning can come nearer with code that does something else, so nothing it finds is kept unless
it matches. `--any-meaning` leaves out the `--keep-meaning` walk and searches with every rewrite from the start. A near
miss `keep` would have taken from it is named with the words "read before keeping" and is not written. It runs all the
`--passes` given.

`--learn DIR --learned-header include/learned.h` adds what the matched sources under `DIR` declare to that header of the
project, after the passes, one declaration at a time. A declaration is added only when a matched function uses its name
and includes the header, and every matched function that uses it, or includes the header, is still `SAME` with the
declaration in place; else the header is put back as it was. A name the header already declares is left alone. The matched functions are those of
`.reddington/functions.toml` and those this run matched. A header that no matched source includes is given nothing. A
function that reaches the header only through another header, and does not name the declaration, is not gated again.

`sweep` does not run git. Read what it kept before committing it.

## `keep`, `score` and `diff`: work on attempts at open functions

Drafts, search results and hand work give many sources for one function. Three commands keep the best of them, show
where the open ones stand, and show what still differs. All three read the function from a function list: pass the open
list that `open` writes, `--functions .reddington/open.toml` (the default is the matched list,
`.reddington/functions.toml`, which holds no open function). The first line of a source, `// 0x00401000 OPEN flags=-3 size=10`, names the function by
its address, and the list entry with that address gives the symbol and the gap to the next function. The compared extent
is the header's `size=`, checked against the gap as for every open function. The header's `flags=` gives the switches,
and the switch override file (`--flags-file`) outranks it, as in single-function mode. A source whose first line is no
header, or names an address the list lacks, is reported and left alone. Every source is gated where it is, and nothing
is written before the gate has answered.

`keep --candidate PATH` takes a source or a folder of sources (repeat the flag for several). For each function that has
candidates it gates them all, and the source the list keeps for the function (the entry's `source`), `--jobs` at a
time. The best candidate is the one that matches, or else the one with the smallest `DISTANCE`, compared field by field
in the order of the tuple; a tie goes to the first path. It is written over the kept source only when

- it is `SAME` with nothing masked, or
- the kept source also measures, and the candidate is strictly nearer, or
- nothing is kept and at least a tenth of the target's bytes are right. The target's bytes are the gap to the next
  function for an open function, so a stub that declares a short size cannot pass. `--floor N` asks for more, from 10
  to 100 percent, for one run; nothing lowers the floor below a tenth. It is a flag only, so no other run takes it up.

Sources are compared by `DISTANCE` over one size only. An open function takes its size from each source's own `size=`,
so two sources may be measured over different stretches of the target, and the shorter stretch is the easier one. The
kept source sets the size; with none kept, the largest size a candidate declares does. A candidate that declares another
size is named on the line and is not compared. A match is the gate's own answer at its own size and is not held to this.

A kept source headed `MATCH` is never replaced and never compiled. A kept source that does not compile, is refused, has
no readable header, or holds more than one function (a whole-file module: `keep` rewrites a whole file) stays as it
is, with the reason on the line: a person decides about it.

The written header says `MATCH` only when the gate said `SAME` for that candidate, whatever the candidate's own header
said, and the file is gated once more after it is written; if that does not say `SAME`, the file is put back. A source
that does not match gets `// OPEN: <--note>` (else the kept source's note, else "does not match yet.") and the
`// DISTANCE` line of the measurement under its header. The rest of the source is the candidate's, byte for byte. The
gate does not read the `size=` field of a `// DISTANCE` line as a declared size. A `--note` of more than one line, or
with `flags=`, `size=` or `behind=` in it, is refused, as the gate would refuse the source it made.

One line is printed for each function, `KEPT ...` or `STAYS ...`, and one for each source that could not be read,
then a count. The exit status is 0 when the run finished and 3 for a bad argument.

`keep --add-symbols` fills a gap in the symbol map while it keeps. A source whose every byte is right can differ only
because the map lacks a name. The address the target's reference implies says which name to look up, and by itself adds
nothing: the reference would prove itself. An entry is added only when the name's address is proven without the source
being checked, and the two agree:

- a library given with `--lib` places a function of that name at exactly one function start (the starts of `--table`,
  `tables/functions.csv`, and of the function list); or
- another source of the list defines the name, and that source is `SAME` with nothing masked at its listed address.

Names of the program's import table need no entry, as the gate resolves them itself. Data names have no proof here and
stay suggestions. A name proven at another address than the source refers to is printed with both addresses, and the
source stays `DIFFERENT`. An entry is written only when the source that needed it is kept as a `MATCH`, with its proof
in a comment above it, and an `ADDED` line is printed. It needs `--symbols` with a TOML map and cannot be used with
`--symbols-sha256`. `search` does not take the option: run `keep --add-symbols` over what it leaves in `nearest`.

`score --candidate PATH` gates every source whose first line says `OPEN` and lists them nearest first, the ones that
now say `SAME` before the rest. A source that cannot be gated is a row of its own (`ERROR`, `REFUSED`,
`COMPILE-FAILED`) and never ends the run. It writes nothing. Run it after a new release of Reddington, a new compiler
or a change to a shared header.

`diff --candidate FILE` prints the gate's own line for one source and, when it does not match, the target's
instructions (`-`) beside the source's (`+`). Registers are as they are, call targets and addresses read `A`, and a
jump is shown by its offset in the function. A number that is not an address is shown as it is, so a constant that
differs stays visible. It reads the instructions of 32-bit targets only and refuses a 16-bit one. The output is a
disassembly of the program: read it, do not commit it. Exit 0: `SAME`. Exit 1: `DIFFERENT`. Exit 2: the source does
not compile or is refused. Exit 3: bad arguments.

## `name`: guessed function names

```sh
reddington-x86gate name --source src/score.cpp --as AddScore --from GUESS --confidence low \
  --target GAME.EXE --compiler-dir cc
reddington-x86gate name --list [--src DIR]
```

A function starts as `fn_00401000`, its name from its address. `name` gives the definition a real name and writes a
marker directly above it:

```cpp
// 0x00401000 MATCH flags=/O2 size=12
// fn_00401000 (src: GUESS, low)
int AddScore(int points)
{
```

The marker keeps the address name and says where the name came from: `EXE` (the program states it, in a debug string
or a table of names), `TRACE` (runtime evidence) or `GUESS` (chosen by reading the code), each with `high`, `medium` or
`low` confidence. `grep -rn "src: GUESS" src` lists a group, and `name --list` prints every guessed name. Naming a
named function again replaces the name and the tag; the address name stays.

This is the convention of the Body Harvest decompilation's `docs/naming-conventions.md`, with these differences:

- The address name is `fn_ADDRESS`, as Reddington's sources spell it, with no region in front. There is no second line
  for another release: a second program or version has sources and header lines of its own.
- A marker with no tag is not a marker. Body Harvest treats one as an older, reviewed name; Reddington has none, and an
  untagged comment that mentions `fn_ADDRESS` is common in drafts.
- The function's `// 0x...` header line stays as it was, because it is what the gate and the tools read; the marker is a
  second comment, on the definition.
- Nothing here makes `TRACE` names by itself, as Reddington has no runtime tracer.
- Globals, types and enums are not covered: this is about functions.

`name` changes every use of the old name in that source's code (not in comments or strings), then asks the gate about
every function of the source that the function list has (for an open function give the open list,
`--functions .reddington/open.toml`). When an answer differs from the one before, as when the new name is part of another
function's name in the same file, the source is put back. It refuses a name another function of `--src` has (named so by
a marker, or defined at the top level of another source as a member of the same class, or as no member), a name
that holds eight or more hex digits with a number among them, or starts `fn_` or `g_`, and a source whose function has no single definition at the top
level. `--address` says which function, for a source with several. It needs the function list, and the list has to be
written again afterwards (`reddington tools function-list`, and `open` for an open function): the list then names the
function by the guessed name, unless the source states a `// SYMBOL:` line.

`name` does not rename callers. Callers in other files keep declaring and calling `fn_ADDRESS`, the address name, which
the gate resolves from the address as before. A caller changed by hand to call the guessed name needs an entry for the
compiler's spelling of it in the symbol file. `relink` has not been tried on a renamed source: it tells a file's
byte-identical functions apart by the address in their names, which a renamed function no longer has.

`keep` and `sweep` carry the name to a rewrite that still spells the address name or has dropped the marker. `twins`,
`similar` grafts and `port` do not hand it on: the other function is named by its own address. 16-bit programs and
`.asm` sources cannot be named with this command.

## `unjump`: a draft with fewer gotos

`unjump --candidate PATH` (a source or a folder; repeat for several) writes each source again with fewer `goto`s and the same control flow, under its own
leading comments, and prints how many it held before and after. A file with nothing to take out is left alone. It
compiles nothing: gate the files afterwards, as the compiler may lay the new spelling out otherwise. `search` also
starts from this spelling of a draft that has gotos.

## `cleanups`: the routines that come with a parent

`cleanups --candidate src` reads, for each source, the unwind table of its function in the target, and gates every
clean-up routine and frame handler that none of those sources heads yet, as `<symbol>|cleanup:N`. Those that say `SAME`
with nothing masked get a `MATCH` header behind the parent's block of comments, after a blank line, with a `SYMBOL:`
line each, so that the function list and `regress` take each as a function of its own. No addresses are typed. Only a source
headed `MATCH` is read. Visual C++ frames only. The source must be headed with a function the list has. Name the whole source folder, so that a routine
headed in another file is not headed twice.

## `nearmiss`: gather the near misses

Every search leaves its nearest spellings behind. `nearmiss` reads the folders of any number of searches and makes one list of what is
worth another try:

```sh
reddington-x86gate nearmiss --run found1 --run found2 --functions .reddington/functions.toml --drafts drafts.toml --out near
reddington-x86gate search ... --functions near/functions.toml --shake 6000 --out found3
```

- It keeps the three nearest spellings of each function that no run solved, that `--functions` does not hold and that came within
  `--close` of the target. With `--drafts` the first drafts of those functions go in as well: a near spelling can have lost what
  the target needs.
- It prints how many functions have the same difference left, the largest group first, and `near/nearmiss.csv` has a row for each. A
  group is a rewrite that is missing. Write one of its functions by hand, see what you did, and put that into the table of rewrites
  with a test; the next search then solves the others. It compiles nothing and takes seconds.
- `near/faults.csv`, which `search` writes too, lists each difference with the addresses that have it, the most shared first: the top
  row is the next rewrite to add.
- `search --depth 2` tries every rewrite, and pairs of them, on each draft in place of random ones, and gives the same result each
  run. It does not go with `--shake`, which belongs to the random search.

## `adopt`: use another project's decompiled C

Somebody may have published a decompilation of the same program that does not build: a decompiler's output with names and types
put in. `adopt` makes sources of it that `port` and `search` take:

```sh
reddington-x86gate adopt --target <exe> --functions .reddington/functions.toml --table tables/functions.csv \
  --from ../other/src --types ../other/types.h --flags "/O2" --out adopted
```

`--types` is optional: a decompiler's own export, one file for each function with the function named by its address, needs
none. `scripts/ghidra/ExportDecompiled.java` writes such an export from Ghidra. Tell it first how each function is called,
so that it shows the arguments of each call:

```sh
reddington-x86gate shapes --target <exe> --table tables/functions.csv --out shapes.tsv
analyzeHeadless <project> x -import <exe> -scriptPath scripts/ghidra -postScript ExportDecompiled.java <folder> shapes=shapes.tsv
```

`--learn <folder>` (also on `search`, `draft` and `shapes`) uses what the project's `MATCH` sources and headers declare:
signatures, globals and, for `adopt`, structures. `adopt` includes the system headers for a source that names their types or
calls an imported function by name, and defines `bool` for a compiler that has none. `--draft-unknown` also writes a
function that reads a value the decompiler had no source for; the source says `// APPROXIMATED:`, and `keep` and `sweep`
never keep it.

Each `.c` file under `--from` holds one function. It becomes one source with the declarations it needs from `--types`: structures
whole only where a member is used, decompiler types as plain ones, `__thiscall` functions as methods. A function with something in it that
has no C (`CONCAT`, `unaff_EBX`) is left out; `refused.csv` says why.

It also finds out which function of the target each one is. A label that kept its address settles that. What a settled function
calls, and who calls it, narrows down the others, and the constants decide between what is left. `names.csv` has the result. It
is a proposal: nothing is compiled.

A source found in the target also gets the forms with ifs and loops that `draft` gives its own. With `--compiler` they are
spelled for that compiler's dialect as `draft`'s are (below): `!!x` for a compiler older than `bool`, the string-instruction
switch added to `--flags` for a source that calls a string function, the frameless switch and dead-code endings for Borland,
and a second source as `.c` for a compiler that builds C and C++ differently. The sources of the program as it came stay `.cpp`.
Without `--compiler`, nothing is added.

- `all.toml` lists every source, as it came and in its best form. Give it to `port --solved`: that looks for equal code anywhere in the program, so it needs no pair.
- `functions.toml` lists those found in the target and still open, with their sizes. Give it to `search`.

Keep the other project's files and the folder that `adopt` writes out of the repository. Look at their licence before you use them.

## Which stage asks which dialect field

What a compiler wants spelled differently lives in one place, its dialect (`internal/adapters/x86/lift/dialect.go`). A catalog
profile names its dialect in its own row (`Dialect` in `internal/adapters/x86/family/profile.go`); the start of an id decides
only for an id the catalog does not hold. A stage never tests a compiler's name, its family or a file extension: it asks the
dialect, or for the language of a source, `gate.SourceExt`.

| Stage | Asks | For |
|---|---|---|
| `draft`, `adopt` | `NoBool`, `Intrinsics`, `Frameless`, `DeadJump`, `AlsoC` | `!!x` for a cast to `bool`; the string-instruction switch for a draft that calls a string function; the frameless switch for code that makes no frame; the same draft with dead code behind its returns; each draft a second time as `.c` |
| `draft` only | `StackThis` | the object of a method passed on the stack (`adopt` reads the code for pairing and does not ask) |
| `seeds`, `rounds` with `--lift` | `Arguments`, `Blocks`, `DeadJump` | how the lifter writes an argument, a forward branch and a jump to the next instruction |
| `search` (`nearmiss` only reads what it wrote) | `SwitchSets`, `DeadJump` | the switch sets a near miss is tried under; the dead-code endings tried on the nearest spelling |
| the gate under `search` | `LineInfo`, `Batches` | `/Zd` (which instruction comes from which line); forty spellings in one run. Both are Visual C++ only. Microsoft C 7.0 and the 386 compiler have neither, because nothing says that they take them |
| the worker's flags generator | `VariedSets` of the profile | varies the switch set in a source's own header, one switch at a time (Microsoft C 7.0 only) |
| `port`, `similar`, `twins`, `twinround` | nothing | they keep a candidate in its source's language (`SourceExt`) and spell nothing |

Two things are not dialect fields and are the same for every compiler: `draft` adds `/Zp1` to a set when the source packed a
structure, and `draft` and `adopt` read `/Gr` or `-Gr` in `--flags` as arguments in registers. Both are Microsoft spellings.
Borland's pack switch (`-a1`) and its register convention (`-pr`) are not known to be the same thing, so they are left out
until a measured compile confirms them.

Known gap: one command uses two resolvers of the dialect. `draft`, `adopt` and `search` resolve it from `--compiler` as
given, so a run that names none is spelled for as generic C (and `search` picks its switch sets as generic), while the gate
under `search` resolves the profile that no name defaults to, which for the default Visual C++ profile asks for `/Zd` and
batches. The two are not made one here, since that would change what a run without `--compiler` writes. Name the profile.
`TestADefaultRunIsSpelledAsGenericAndCompiledAsItsDefaultProfile` pins today's behaviour, so a later fix shows as a change.

`msvc-1.5` and `msvc-1.52` are older than `bool` and are spelled for it. So are `msvc-2.0` and `msvc-4.x`: Visual C++ 4.2 takes `bool`
as a name for `int` that its headers define and has it as a type from 5.0. `msc-5.1`, `msc-6.0` and `quickc` are filed under the
`msvc` family but are Microsoft C compilers, and name the `msc` dialect.

## `port`: use what another program already matched

Two releases of a program, or two programs built from shared sources, hold many of the same functions at other addresses.
`port` takes the sources matched for one and tries them on the other:

```sh
reddington-x86gate port --target <exe> --functions .reddington/functions.toml --table tables/functions.csv \
  --compiler-dir <dir> --compiler msvc-5.0-sp3 --solved ../other/.reddington/functions.toml --out ported
```

It compiles each source of the `--solved` lists with this program's compiler, looks up the open functions with the same
instructions, and reads there what each `fn_XXXXXXXX` and `g_XXXXXXXX` of the source stands for in this program. A name that
would have to be two addresses rules the function out. The renamed source goes through the whole gate like any other;
`accepted/` holds the ones it called `SAME` (or `SAME-MOVED`, with `--moved-blocks`), and `port.csv` says which source each
came from. Sources that differ only in their addresses are tried once. Run it again after a search has found more.
A source the C reader cannot read is not ported; `port` names it and the reason on standard error.

A source of a `--solved` list is looked for under the folder that holds the list's `.reddington` folder (or beside the
list). When it is not there, `port` looks for the same path from the working directory, for a repository that holds several
programs and lists its sources from the repository root so that they share headers. A source found in the first place is
never replaced by one in the second.

## Switch sets in the source header

A function's source starts with a header comment, for example `// 0x0044081d MATCH flags=-3 -O1`. That `flags=` is the
project's durable record of the function's switch set. With `--flags-from-header` the gate uses it. The precedence is
`.reddington/flags` in the scratch tree (single mode only, for local experiments), then the source header, then the `flags`
of the function list. The header is read strictly (`gate.HeaderFlags`): only the block of `//` lines at the very top of the
file counts (a blank or code line ends it), there may be one `flags=` in it, it must name at least one switch, and every
switch must be on the allow list. A header that breaks a rule makes the gate refuse the source (exit 2) before compiling.
`regress` and `stitch` read headers too when they are given the flag. The pinned function list is never edited by a patch:
its `flags` is the baseline, and the header wins.

## Open functions

A function list entry has either a `size` (a matched function) or a `gap` (an open one), never both. `gap` is the distance to
the next function start: an upper bound on the size, not the size. An open function gets its size from its source header,
`size=N` (read strictly: the header block only, once, a plain decimal number from 1; N may not exceed the gap). The gate then
holds the candidate to that size exactly, as for any function. When N is smaller than the gap it adds one rule: the compiled
function must end in a `ret` (`c3`, or `c2` with a 16-bit count) at that size. Borland compiles a function to one shared
epilogue, so a function that really ends at the declared size ends in a ret there, and a candidate that equals only the first
bytes of a longer function and stops before its ret is DIFFERENT (`the function does not end in ret at size N`). Real data shows
that what follows a function up to the next Ghidra start is often other code or data, not padding, so the gate does not judge
those bytes: a SAME carries the note `bytes N..gap follow the function (not verified)`. A source with no `size=`, a bad one, or
one larger than the gap is refused (exit 2). `reddington-x86gate --functions open.toml --function NAME --flags-from-header` runs it; an
entry with no `flags` takes them from the header.

## One function, one confirmation

A match is only a claim until the trusted verifier confirms it. The server counts a function as matched only on a `verified`
ledger event, written by `POST /verified` when the claim is signed with the project's verifier key. `reddington-worker
--process` reports a confirmation when `REDDINGTON_VERIFIER_SEED` is set (the verifier's seed, never a contributor's), and for
a func-bytes run it verifies the first claimed key in sorted order only: several switch sets can reproduce one function, and
that function is verified once and gets one pull request. The `flags` generator offers nothing for a source whose header says
`MATCH`.

## The `flags` generator

`internal/adapters/x86/flagsgen` is the generator kind `flags`. It proposes the same source compiled with another switch set,
as a one-line edit of the source header (the `flags=` value is replaced, or ` flags=SET` is added to the first header line,
or a one-line header is added to a file that has none; line endings and every other byte are kept). The candidate's only
file is the function's source, so what the worker scores, what the trusted verifier repeats and what a pull request would
carry are the same bytes. The project's verify command needs `--flags-from-header`.

The sets come first from the project, whatever its compiler: those its matched functions use most (the `flags=` of the
matched list, `work.functions`, which the config pins), most used first, ties in text order. Entries with no switches are
not counted. Then come the family's default sets (`scaffold.DefaultSets`: the six Borland sets measured on Widget Workshop;
six `cl` optimisation sets for Visual C++, not measured) that the list does not already hold, up to six in all, so a
function whose switches the project has not used yet can still be found. With nothing matched the sets are the defaults. The
order defines the shard positions, so every worker sees the same one. Changing the rule or its order is a version change
(`flagsgen.SetsVersion`, 2; version 1 was a fixed list of six Borland sets).

The compiler comes from the config's `compiler_id`: a runnable profile (`borland-4.52`, `msvc-7.1`) is checked as `--compiler`
checks it, and any other name of a known family (`borland-cpp-4.5`, `msvc-6.0`) goes by that family's object format, `omf` or
`coff`. A `compiler_id` of a compiler with no family in the gate is refused; an empty one is the gate's default, Borland.

The set the source header already declares is left out. Sharding is by position, as for every generator: position % shard
count equals the shard index. Every set is checked against the allow list of that compiler when the generator is built
(`gate.CheckSwitchesFor`), so it can never propose a set the gate would refuse (a Borland switch in a Visual C++ project, or
the reverse, is an error), and a header that breaks the strict rules is an error. A candidate is a match only when the gate says so. Several sets can match one function (a one-call wrapper compiles
the same under `-O1` and `-O2`); each is verified on its own.

## The trusted processor

For a func-bytes project, `trusted.Submission` carries `FuncBytes` (the function, the target and the pinned function list on
the verifier's machine, and an optional symbol map). The processor adds, from the config and never from the caller: the
function list's SHA-256, the runner, the accepted target SHA-256 list, and the toolchain directory as the compiler
directory. The verifier refuses a target whose SHA-256 is not in the list before it runs anything. `reddington-worker
--process` needs `--function`, `--target` and `--functions` for such a project.

## Output and exit codes

The single-function mode prints one line; `regress` and `stitch` print their own reports (above). Normal results go to stdout; an exit-3 problem goes to stderr.

| Exit | Meaning | Example line |
|---|---|---|
| `0` | same bytes | `SAME 11 bytes at 0x0043c8a4 (resolved 0, masked 0)` |
| `1` | different bytes, or the object has no such function, or its size is not `size` | `DIFFERENT byte 9 (address 0x00401009) differs` |
| `2` | the compile failed, the compiler wrote no usable object, or a source or header was refused | `COMPILE-FAILED compile failed: exit status 1: Error f.cpp 1: ...` |
| `3` | bad arguments or an unreadable or invalid file (target not PE32 i386, list entry missing, address outside the file, a switch not on the allow list, a pin that does not match, a list inside the tree under `--strict-paths`) | `ERROR --target is required` |
| `4` | with `--moved-blocks` only: the same instructions with blocks that lie elsewhere, which is not a match ([above](#functions-whose-blocks-were-moved)) | `SAME-MOVED 22 bytes in 2 pieces from 0x00401000 equal, apart from where the blocks lie (resolved 1, masked 0)` |

Exit 1 and 2 are about the candidate source; exit 3 is about the setup, so a caller can retry a candidate on 1 or 2 and stop
on 3. Exit 4 is never a match: only exit 0 is.

## Object formats

- OMF (Borland C++ 4.x and 5.x): the record types THEADR, COMENT, LNAMES, SEGDEF, GRPDEF, PUBDEF, EXTDEF, COMDEF, LEDATA,
  LIDATA, FIXUPP, BAKPAT and MODEND in their 16-bit and 32-bit forms, with checksums checked. A BAKPAT record (which
  Microsoft C writes without optimisation to fill in forward references) is applied once every data record has been
  read: each value is added to the byte, word or doubleword at its offset, wrapping within that width; a patch that
  names an unknown segment or reaches past the segment's data is a corrupt object. Libraries (`.lib`), Microsoft-style
  COMDAT records, and the records that renumber externals or patch by name (LCOMDEF, CEXTDEF, NBKPAT) are refused with a
  clear error. A Borland virtual segment counts as a function only when its COMDEF places it in a code segment, so a vtable
  is never matched as one.
- COFF (MSVC, i386): sections, symbols and relocations. `/bigobj` files, the import records of an import library and other machines are refused,
  each with its own message.

A truncated or corrupt object is an error, never a panic or a partial result. The OMF and COFF readers have Go fuzz tests
(`go test -fuzz FuzzParse ./internal/adapters/x86/omf`).

## Tests

Every test builds its objects and executables from bytes inside the test (package `x86fixture`) and uses a stub compiler
through the `Runner` interface. No compiler, game file or object from a real project is needed.

## Functions written in assembly

Some functions of a program were written by hand, and no C compiler reproduces them. The profile `masm-5.nt` assembles
`.asm` sources with Microsoft's MASM386 5.NT.02, run as Anachron-R's native build (`BIN/masm386-r` with
`toolset/BIN/MASM386.EXE`). A source states instructions only: the gate refuses `db`, `dd`, `dup`, `org`, `include`,
macros and the other directives that would place bytes or pull in text.

```
reddington-x86gate asm --target PROGRAM.EXE --table tables/functions.csv --functions .reddington/functions.toml --out OUT
cd OUT && reddington-x86gate regress --target PROGRAM.EXE --functions functions.toml --compiler masm-5.nt \
    --compiler-dir DIR --max-masked 0 --symbols-from-names
```

`asm` picks the functions that show signs of hand writing (instructions compilers do not write, flags read straight after
a call, or the other encoding of a register instruction than the matched functions use) and writes a source for each.
`OUT/asm.csv` gives the reasons, and why a source could not be written. Count these matches apart from C matches.
The assembler cannot write 16-bit absolute addresses, so functions that use them are reported and left alone.

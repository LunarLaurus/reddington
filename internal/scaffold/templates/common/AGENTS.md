# Working in this repository

Goal: C++ that a @@PUBLISHER@@ programmer could have written and that the original compiler turns into the bytes
of `@@EXE@@` (@@BUILD@@). The compiler: @@PRODUCT@@.

Read `STATUS.md` first. Read `docs/TOOLCHAIN.md` before you compile anything.
Before any matching work, and before you write a tool, use the skill
`.claude/skills/reddington/SKILL.md`: it says which command of Reddington does the job.

## Start of a session

Put your own `@@EXE@@` in `orig/`. If it is missing, say so. Do not do matching work against another file.
Do not download the game or a compiler: the maintainer supplies both.

## This repository is public

- Never commit the exe, game data, compilers, libraries, objects, disassembly listings or raw decompiler output.
- Never commit internal host names, addresses, home paths or credentials.
- Never write the maintainer's name, email address or other personal details anywhere in this repository, its
  history, issues or pull requests. Use the public handle `@@OWNER@@`, or "the maintainer".
- Pushing, opening pull requests and posting on other people's repositories need the maintainer's yes.

## Matching one function

Needed: address, size, compiler switches.

1. Read only that function, with any disassembler (GNU or LLVM `objdump`, or capstone). Never commit the output.
2. Search `src/` for the addresses, offsets and strings it uses. Reuse known types.
3. Write plain C++ of the time. No inline assembly, byte arrays, fixed addresses, padding arrays or stub functions
   that only steer the layout. A function or global that is not written yet is named after its address:
   `fn_00405a45`, `g_0040c41c`.
4. Compare with the Reddington gate:
   ```sh
   reddington-x86gate --target orig/@@EXE@@ --function @@PREFIX@@_XXXXXXXX \
       --functions .reddington/functions.toml --functions-sha256 <sha256 of that file> \
       --compiler-dir <compiler folder> --compiler @@COMPILER@@ --symbols-from-names --max-masked 0
   ```
5. Only `SAME` counts. `DIFFERENT` names the first difference.
6. Work on the first difference only.
7. After two rounds that do not move the first difference, stop. Leave an `OPEN:` comment with that difference
   and what was tried.

Above each function write its address and state, for example `// 0x004031ab MATCH flags=@@FLAGS@@ size=57`.
One function per file, `src/@@PREFIX@@_<address>.cpp`. Identify functions by address and not by their bytes.

## Reporting

- Quote the tool's own line. Never report a match from memory.
- Unknown stays unknown. Mark guessed names and types as guesses and say where the others came from.
- A check that compared nothing has failed.
- Count progress in matched bytes of the program's own code, without library code.

One job, one result, one commit. Then update `STATUS.md` in a few lines.

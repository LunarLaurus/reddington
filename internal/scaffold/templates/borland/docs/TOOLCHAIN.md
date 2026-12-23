# Toolchain

`@@EXE@@` is matched with Reddington profile `@@COMPILER@@`, switches `@@FLAGS@@`:
@@PRODUCT@@.

How it was identified: not written yet. For a Borland-built exe, record:

- The linker version in the PE optional header (TLINK32 writes 2.25 for Borland C++ 4.5, for example).
- The run-time library's copyright banner in the data section, which names the library version and year.
- Borland type records (`@$xt$...`) and the virtual tables near them, which name the program's classes.
- Which functions first gave `SAME`, and with which switches. A guess stays marked as a guess.

Switches: `-3` (386 code) is the usual base. Register variables (`-r` or `-r-`), the optimisation set (`-O1`,
`-O2`, `-Od`) and the calling convention change the bytes. Record the switches of each function in its header
line. The Borland code generation notes of the matching kit list symptoms and their causes: look a difference
up there before changing the source.

# Toolchain

`@@EXE@@` is matched with Reddington profile `@@COMPILER@@`, switches `@@FLAGS@@`:
@@PRODUCT@@.

How it was identified: not written yet. For an exe built with Microsoft's early 32-bit C compiler, record:

- The linker version and the layout of the PE header: the earliest builds carry the PE signature with no optional header.
- The C run-time library's version strings, and which library functions match the library that came with this compiler.
- Which functions first gave `SAME`, and with which switches. A guess stays marked as a guess.

The compiler is `cl386`, which runs three passes and writes 32-bit OMF. Reddington runs only a recompiled build of it
(`BIN/cl386-600-r`), and the compiler's toolset must be given. Its switches are those of the 16-bit Microsoft C 7.0
compiler. The compiler takes the source as C whatever the file is called, so a `.cpp` name does not make it C++.

Switches: the starting switches `@@FLAGS@@` are a place to start from and were not measured. `/O1`, `/O2`, `/Ox` and `/Od`
give different bytes, as do the processor switches (`/G2`, `/G3`). Record the switches of each function in its header line.

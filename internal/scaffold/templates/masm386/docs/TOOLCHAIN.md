# Toolchain

`@@EXE@@` is matched with Reddington profile `@@COMPILER@@`, switches `@@FLAGS@@`:
@@PRODUCT@@.

This profile assembles functions that were written by hand. It runs only a recompiled build of the assembler, and the
assembler's toolset must be given. The source is assembly; the only data it may declare is a jump table of its own labels.

Switches: `@@FLAGS@@` keeps the case of names, which the gate needs to resolve them. Record the switches of each function in
its header line.

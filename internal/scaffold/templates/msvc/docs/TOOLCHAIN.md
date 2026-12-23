# Toolchain

`@@EXE@@` is matched with Reddington profile `@@COMPILER@@`, switches `@@FLAGS@@`:
@@PRODUCT@@.

How it was identified: not written yet. For a Microsoft-built exe, record:

- The linker version in the PE optional header (`MajorLinkerVersion.MinorLinkerVersion`).
- The Rich header, if there is one: each record is a product id, a build number and an object count. The
  compiler's build shows how many C and C++ objects it wrote. Reddington's profile lists the `@comp.id`
  values measured for this compiler, and the gate refuses an object whose stamp is not one of them. Visual
  C++ 5.0 writes no stamp, so its objects show as records with no product.
- The C run-time library: its version strings, and which library functions match the library that came with
  this compiler.
- Which functions first gave `SAME`, and with which switches. A guess stays marked as a guess.

Switches: `/O1` (small code) and `/O2` (fast code) give different bytes, as do `/Gy`, `/Oy-` and the calling
convention. Record the switches of each function in its header line. When a function will not match, try the
other optimisation level before anything else.

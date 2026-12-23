# Status

Keep this to one page.

## Count

Matched functions: 0, 0 bytes of at most @@CODE_BYTES@@ (0.00 percent).

Count a function only when the Reddington x86 gate printed `SAME` for it, every call and global resolved
against the original and no byte masked.

- @@GHIDRA_COUNT@@ functions is Ghidra's count (`ghidra_functions.txt`). The run-time library and the import
  thunks are not separated from the program's own code yet, so every function counts as the program's own.

## Next

1. Separate the run-time library and the import thunks from the program's own code.
2. Match the program's functions, smallest first.

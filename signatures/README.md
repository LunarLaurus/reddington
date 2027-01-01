# Signature stores

One `name.lib.sig.gz` per library, in a directory per toolset. `reddington-x86gate identify` ranks the toolsets with
them, and `libmatch` names library functions with them without the library; see
[signature stores](../docs/X86.md#signature-stores-naming-library-functions-without-the-library). A store holds names,
lengths, relocation positions, hashes and callee names, and no byte of any compiler or library.

The release zips and the worker image carry this directory beside the programs. A release of the bare `reddington` binary
has it as a zip of its own, `reddington-vX.Y.Z-signatures.zip`, to unpack beside the binary.

| Directory | Toolset | Libraries |
|---|---|---|
| `borland-4.02` | Borland C++ 4.02 | `CW32`, `CW32MT` |
| `borland-4.52` | Borland C++ 4.52 | `CW32`, `CW32MT` |
| `msvc-4.0`, `msvc-4.1`, `msvc-4.2` | Visual C++ 4.x | `LIBC`, `LIBCMT`, `NAFXCW` |
| `msvc-5.0-sp3` | Visual C++ 5.0 SP3 | `LIBC`, `LIBCMT`, `NAFXCW` |
| `msvc-6.0` | Visual C++ 6.0 | `LIBC`, `LIBCMT` |
| `msvc-7.1` | Visual C++ .NET 2003 | `NAFXCW` |

The sets are not equal: a toolset without its MFC library names no MFC function, and `msvc-7.1` has no C runtime store,
so its count does not compare with the others for a program that uses no MFC.

No 16-bit toolset has a committed store: the sets tried did not rank a program of known compiler first. Not covered,
because `libmatch` does not read the library: Borland C++ 5.0, 5.02 and 5.5.1, the Microsoft 386 C preview of 1991 and
the MFC libraries of Microsoft C/C++ 7.0.

Make a store from a toolset you hold:

```
reddington-x86gate libmatch --write-store signatures/TOOLSET TOOLSET-DIR/LIB/LIBCMT.LIB [more libraries]
```

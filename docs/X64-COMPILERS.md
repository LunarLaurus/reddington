# Modern MSVC x64 compilers: stamps, COFF and PE32+ notes

A companion to [X86-COMPILERS.md](X86-COMPILERS.md) covering the measured differences observed when parsing synthetic
64-bit AMD64 (`0x8664`) objects and PE32+ (`0x20b`) headers produced by Visual C++ 2012, 2017 and 2019.

Each claim below is **measured** by compiling tiny synthetic C and C++ probes with `/c /O2 /GS` and `/c /O2 /GS-`
(with `/EHsc` for C++) and reading the resulting COFF objects without linking or executing them.

## `@comp.id` stamps (measured)

As on 32-bit x86, every object carries an absolute symbol `@comp.id` whose high 16 bits are the product id and whose low
16 bits are the back-end build number. The linker copies these entries into the PE32+ Rich header, which `pe.RichHeader`
reads unchanged.

| Toolset | `CL.EXE` | `C1.DLL` / `C1XX.DLL` / `C2.DLL` | Product version | Stamp (C, C++) |
|---|---|---|---|---|
| VS 2012 | 17.00.61030.0 | 17.00.61030.0 | 11.00.61030.0 | `0x00ceee66`, `0x00cfee66` (build 61030) |
| VS 2017 | 19.16.27054.0 | 19.16.27054.0 | 14.16.27054.0 | `0x010469ae`, `0x010569ae` (build 27054) |
| VS 2019 | 19.29.30159.0 | 19.29.30159.0 | 14.29.30159.0 | `0x010475cf`, `0x010575cf` (build 30159) |

Notice that product ids changed between VS 2012 (`0xce`/`0xcf`) and VS 2017/2019 (`0x104`/`0x105`), while VS 2017 and
VS 2019 share product ids and are distinguished by build number (`27054` vs `30159`).

## COFF object differences (measured)

| Property | VS 2012 (17.00.61030) | VS 2017 (19.16.27054) | VS 2019 (19.29.30159) |
|---|---|---|---|
| Machine | `0x8664` | `0x8664` | `0x8664` |
| Main code section name | `.text` | `.text$mn` | `.text$mn` |
| Unwind / EH sections | `.pdata`, `.xdata`, `.text$x`, `.rdata` | `.pdata`, `.xdata`, `.text$x`, `.rdata` | `.pdata`, `.xdata`, `.text$x` (compact `.xdata`) |
| `.chks64` checksum section | absent | present (8 bytes per section) | present (8 bytes per section) |
| Observed relocations | `ADDR32NB` (3), `REL32` (4), `REL32_4` (8) | `ADDR32NB` (3), `REL32` (4), `REL32_4` (8) | `ADDR32NB` (3), `REL32` (4), `REL32_4` (8) |

`coff.ParseAMD64` keeps `coff.Parse` strictly i386 (`0x14c`) and supports the AMD64 relocation types including
`REL32_1` through `REL32_5` (types `5` through `9`). Those types mask only the 4-byte RIP-relative displacement and
leave the trailing 1- to 5-byte immediate operand unmasked so constant changes are still caught.

## PE32+ header differences

`pe.ParsePE32Plus` reads 64-bit AMD64 PE32+ images (`machine 0x8664`, `magic 0x20b`) separately from `pe.Parse`
(`machine 0x14c`, `magic 0x10b`):

- `ImageBase` is 8 bytes at optional-header offset `24`.
- `NumberOfRvaAndSizes` sits at optional-header offset `108`, and data directories start at offset `112`.
- In addition to Export (0), Import (1) and Base Relocation (5), `Image64` exposes the Exception / `.pdata` directory (3)
  and the TLS directory (9).

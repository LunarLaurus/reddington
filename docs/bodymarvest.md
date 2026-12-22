# Body Harvest adapter (pilot project)

Reddington's first registered project is
[`jaytheham/body-harvest-decompilation`](https://github.com/jaytheham/body-harvest-decompilation)
(`master`). The adapter lives in `internal/adapters/bh`; the config fixture lives
in `testdata/bh/config.example.toml`.

This document records *facts about that repo*, not values we guessed. Where a
hash is not yet measured, the fixture uses a clearly marked
`REPLACE_WITH_...` placeholder. A placeholder is never treated as a real pin by
the client: verification fails closed.

## What the public repo actually vendors

`tools/ido5.3_recomp/` is committed in the **public** repo. It is the **open
IDO 5.3 recompilation**, not a proprietary IDO binary, so a client may download
and hash it locally. The following listing is the exact contents returned by
the GitHub contents API for `tools/ido5.3_recomp` on `master`
(`GET /repos/jaytheham/body-harvest-decompilation/contents/tools/ido5.3_recomp`,
retrieved 2026-11-30). The last column is the **Git blob SHA-1** reported by the
API — it is a git object id, *not* a SHA-256 of the file bytes.

| File | Bytes | Git blob SHA-1 |
|---|---:|---|
| `acpp` | 145624 | `afc88c0e29b72a2d795bcbcf2dae1e101c2e0e50` |
| `as0` | 178392 | `cdac712e5f14b23c6740c6270396438aaee99574` |
| `as1` | 919768 | `f89911f80f3cebfbd92c355dc6e42c6f9197db86` |
| `cc` | 239832 | `be5bed557d906eaaa033ca37a6d7e0188bbbc1e2` |
| `cfe` | 788704 | `c257f65a62003a529954bb1ff2c5f1e8adb7c84a` |
| `copt` | 2889952 | `5fe25bbf852012a90913b736e382358016805e66` |
| `err.english.cc` | 44120 | `6976e38a9530539904faa833432245a8cf35d3a1` |
| `ld` | 633048 | `3b3fb51363fa98c9ad043dbe531687550a8345bd` |
| `strip` | 174296 | `d35b2f9e06a89495f84fc8508fb2d0b4788c46c9` |
| `ugen` | 596184 | `d356300bfc221211f674debe762a86e0f6ebb784` |
| `ujoin` | 88208 | `5a3162799e52f239160efbf2337bea8791c766f5` |
| `uld` | 633048 | `a65a2239ba04f8ca41df10a40f47a113396198b5` |
| `umerge` | 137432 | `36fa5ac6e60b39f84ce38de82fe049c6c8f0806f` |
| `uopt` | 669912 | `f44642087374ba4f52944b2110ddf2f5225e91b3` |
| `upas` | 727256 | `01f94d5d04ab109f434d6dc0faee7a8797610120` |
| `usplit` | 75920 | `5aa4151ed4bec4230622682a783dfd8cedeb6911` |

That is 16 files totalling 8,941,696 bytes (about 8.53 MiB). Reddington hashes
the **whole directory**, not just `cc` (`compiler_dir_sha256`): a toolchain
identity change in any helper must invalidate cached verdicts.

### Measured directory digest

- **Commit:** `a1f8ceaca117b1e23c7a345d1d1be3846d859c3c`
  (`refs/heads/master`, retrieved with `git ls-remote` and checked out with
  `git clone --depth 1 --branch master` on 2026-11-30).
- **SHA-256 of `tools/ido5.3_recomp`:**
  `dd80453f18d1aaf87ccd2be74e0aa4887474b146fb35e89c0140ded63d02866c`.
- **Exact method:** the shallow checkout was placed in the approved temp
  directory `C:\Users\example\AppData\Local\Temp\2\pins`. A
  temporary test file in the existing `internal/verify` package called the
  exported `reddington/internal/verify.HashDir` on
  `<checkout>/tools/ido5.3_recomp`, with the path supplied through the
  `BH_HASHDIR_PATH` environment variable, and printed the result. The digest
  above is that printed value; the temporary test file was deleted immediately
  and is not part of the repository. The checkout's 16 files and 8,941,696
  bytes were cross-checked against the API listing above.
- **Algorithm:** `HashDir` walks every regular file, sorts entries by
  slash-separated relative path, and feeds `relative_path + 0x00 +
  file_bytes + 0x00` into one SHA-256. It does **not** include file mode or
  executable bits, timestamps, or symlink targets. The digest is recorded in
  `compiler_dir_sha256` in `testdata/bh/config.example.toml`. Never copy a git
  blob SHA-1 from the table above into a SHA-256 field.

## Local verification gate

The repo's `Makefile` sets `CC = $(TOOLS_DIR)/ido5.3_recomp/cc`. With a legally
obtained ROM named `baserom.us.z64` at the repo root:

```sh
make -j{n} VERSION=us QUIET=1   # build; {n} is substituted with the worker's CPU count
make verify                     # sha1sum --check bh.us.sha1
```

`make verify` runs `sha1sum --check bh.us.sha1` against the built ROM, so the
config's `match_gate = "rom-sha1"` is checkable entirely on a contributor's own
machine. The ROM itself is **never** bundled, uploaded or written to a result
row — the client stores only its hash. Local verification is a strong signal,
not the final gate: a trusted node re-verifies any claimed improvement under
the same pinned toolchain before a PR is opened.

## What is NOT vendored

A thin client must fetch or the contributor must supply these separately; they
are listed in `extra_assets` and pinned by SHA-256 in the asset manifest:

- **`mips-linux-gnu-*` binutils / cross-GCC** — the assembler, linker and
  cross-compiler binaries are not in the public repo.
- **Git submodules** — `splat`, `asm-differ`, `asm-processor`,
  `decomp-permuter`, `coddog`, `mips_to_c`, `permuter-lens`. These must be
  checked out at the pinned commit; a clone with `--recurse-submodules` is not
  sufficient unless the commit itself is pinned.
- **`rnc_propack_source`** — compression tooling used by extraction scripts.
- **`tools/windows/venv`** — a Python virtual environment is not committed.
  The Windows README requires Python 3.12 to bootstrap; `tools/extract.ps1`
  downloads pinned, SHA-256-checked Windows tools into `tools/windows/venv`.
  Reuse that mechanism when a host Python is present and fall back to an
  embedded portable Python otherwise. A Docker route also exists via
  `tools/make.ps1 -Docker` / `tools/extract.ps1 -Docker` (`bh-container`).

Useful helpers already in the repo that Reddington may invoke as external
commands (never reimplement inline): `tools/native_build.py`,
`tools/native_permute.py`, `tools/permute.ps1`, `tools/permute.sh`,
`tools/asm_diff.py`, `tools/first-diff.py`.

## Asset manifest shape needed by the client

`.reddington/config.toml` points at `.reddington/assets.json` via
`[assets] manifest`. `internal/assets.ParseManifest` accepts either a JSON array
of entries or an object keyed by asset name. Each entry has exactly these fields:
`name`, `url`, `sha256`, `size` and an optional advisory `unpack` string
(`"zip"`, `"tar.gz"` or empty).

The published manifest is `testdata/bh/assets.json`. It pins the **16 real,
publicly downloadable** files of `tools/ido5.3_recomp` at the commit measured
above: each `url` is a `raw.githubusercontent.com` URL carrying the pinned
commit, each `sha256` is the SHA-256 of the file bytes and each `size` is the
measured byte count (the 16 sizes total 8,941,696). For example:

```json
{
  "name": "cc",
  "url": "https://raw.githubusercontent.com/jaytheham/body-harvest-decompilation/a1f8ceaca117b1e23c7a345d1d1be3846d859c3c/tools/ido5.3_recomp/cc",
  "sha256": "d61fc62aa58e726d249663880fde0a180044abebd2a7eb8fd7de0e41771d24a0",
  "size": 239832
}
```

The raw URL was checked independently: downloading `cc` from that pinned URL
into a temp file produced 239,832 bytes with SHA-256
`d61fc62aa58e726d249663880fde0a180044abebd2a7eb8fd7de0e41771d24a0`, matching
the checkout. The file also parses with the client's real parser:
`smokeserver --validate-manifest testdata/bh/assets.json` reports 16 entries.
No `unpack` field is declared — these are raw files, not archives.

**What is deliberately absent, and why.** `mips-linux-gnu-*` binutils, the git
submodules (`splat`, `asm-differ`, ...), `rnc_propack_source` and
`tools/windows/venv` are not vendored in the public repo, so there is no
authoritative content-addressed public download whose bytes we measured. They
are not invented or guessed here. Nor are they written as `REPLACE_WITH_*`
entries in `assets.json`: `ParseManifest` requires `sha256` to be 64 hex
characters, so a placeholder entry would make the whole manifest fail to parse
and the client would fail closed. The ROM hash and pinned base commit are now
known and recorded in `config.example.toml`: the ROM SHA-256 is
`d4b2654d6d903e43454bffdf025eeb4a954d8fafefab64dc5f8cf0e6dd392a74`
(verified against the local dump and `pins.toml`) and the base commit is
`a1f8ceaca117b1e23c7a345d1d1be3846d859c3c`. Server public key and salt
remain placeholders until deployment. The project owner must add real manifest
entries (URL, size, SHA-256) for the absent assets before a real pilot run.

Rules enforced by the resolver: names are bare components (no paths or `..`),
URLs must be valid, the SHA-256 must be 64 hex characters and no name may appear
twice. Each asset is downloaded to a temporary file, checked for exact size and
SHA-256, then published atomically; a bad or truncated download never replaces a
previously verified copy. **`unpack` is advisory only** — bytes are stored exactly
as downloaded, and there are currently no `strip_prefix`, `dest`, `mode` or
`directory_sha256` fields in this schema. The separate whole-directory hash is
declared in `[toolchain].compiler_dir_sha256` in the TOML config and checked by
the verifier on the trusted node. Assets are cached under
`<user data>/reddington/assets/<project_id>/<config_hash>/<asset_name>/`, so a
config or toolchain change automatically gets a fresh namespace.

## Generator contract for this adapter

`NewPermute(base)` snapshots a base tree and implements
`engine.Generator`. `Kind()` is `permute`, and `Generate(baseHash, shardIndex,
shardCount)` returns the candidates at positions where
`pos % shardCount == shardIndex`. The unsharded order is fixed: files sorted by
name, then rewrites in the order `reorder-decls`, `swap-commutative`,
`inc-form`, `mirror-cmp`, `swap-stmts`, `compound`, `hoist-temp`, then each
rewrite's eligible occurrences in source order. `baseHash` only seeds the
name tag; it never changes which rewrites exist.

Each rewrite is meaning-preserving and compiler-checkable:

- `reorder-decls` — swap two adjacent independent declarations.
- `swap-commutative` — swap operands of `+`, `*`, `&`, `|`, `^`.
- `inc-form` — toggle `x++;` and `x += 1;`.
- `mirror-cmp` — rewrite `a < b` as `b > a` (also `<=`, `>=`, `==`, `!=`).
- `swap-stmts` — swap two adjacent simple statements.
- `compound` — rewrite `x = x op y` as `x op= y`.
- `hoist-temp` — split `int t = expr;` into `int t;` then `t = expr;`.

Candidates carry **only the changed file**; the verifier applies them on top of
the base tree. A file containing `_emit`, `__asm`, `.byte`, `naked` or
`__based` is skipped entirely, and any candidate whose result still contains
one of those tokens is dropped. A generator never builds, compares or accepts a
match.

# Assets: where files come from and how they are unpacked

`reddington-assets --help` prints the flags and does nothing else (see [Command line](CLI.md)).

A project lists the files a node needs (compilers, libraries, helper tools) in an asset manifest. The client downloads each
one, checks it, stores it, and can unpack it. This page explains the manifest fields. The cache layout and the offline source
are in [client.md](client.md).

Reddington never stores a proprietary file. A node fetches each asset straight from the public link the project names, and the
hash in the manifest decides whether the bytes are accepted.

## The manifest

The manifest is JSON. Either shape works: an object keyed by asset name, or an array of entries with a `name` field. Every
field below is optional unless marked required. An entry that uses none of the new fields behaves exactly as it always did.

| Field | Meaning |
|---|---|
| `name` | required in the array shape. One plain file name: no `/`, no `\`. The name `unpacked` (in any case) is reserved. |
| `url` | required. Where to download from. |
| `sha256` | required. 64 hex characters. A download with any other hash is thrown away. |
| `size` | required. The exact size in bytes. A download of any other size is thrown away. |
| `kind` | `url` (the default) for an ordinary link, or `archive` for a source archive from a git forge, such as `https://forge.example/owner/repo/archive/<revision>.tar.gz`. |
| `token_env` | The name of an environment variable that holds a token for a private link. See "Private links". |
| `token_scheme` | `token` (the default) sends `Authorization: token <value>`. `bearer` sends `Authorization: Bearer <value>`. |
| `unpack` | `none` (the default), `zip`, `tar.gz` or `iso9660`. |
| `unpack_include` | A list of path prefixes inside the archive. Only matching entries are kept. |
| `unpack_strip` | A number: how many leading path components to drop from every entry. |

For `kind` `archive`, the unpack kind is taken from the link (`.tar.gz` or `.tgz` means `tar.gz`, `.zip` means `zip`) when `unpack` is not
given, and `unpack_strip` defaults to `1`, because a forge archive wraps everything in one folder named after the repository and
revision. Set `"unpack_strip": 0` to keep that folder.

An unknown `kind`, `unpack` or `token_scheme`, a `token_env` that is not a valid variable name, or `unpack_include` or
`unpack_strip` on an entry that does not unpack, is an error when the manifest is read.

## Download checks

1. The bytes are streamed to a temporary file next to the final location. They are never held in memory, so a CD image of
   several hundred megabytes is fine.
2. The size and the SHA-256 are checked. If either is wrong, the temporary file is deleted and nothing is installed. A server
   that sends more bytes than `size` is cut off one byte past the limit.
3. Only then is the file renamed into place. It is stored exactly as downloaded.
4. Only after that is anything unpacked.

An asset that is already installed and still matches its pin is not downloaded again.

## Unpacking

The unpacked files go to a separate directory, beside the downloaded file:

```
<user data dir>/<app>/assets/<project>/<config hash>/<name>               the download, as fetched
<user data dir>/<app>/assets/<project>/<config hash>/unpacked/<name>/     the unpacked tree
```

The program that runs the compiler should be pointed at `unpacked/<name>`. The Go helper `assets.UnpackedDir(app, project,
configHash, name)` returns that path. The stamp file and the temporary directories (below) sit outside `unpacked/<name>`, so a directory hash over that tree
(for `toolchain.compiler_dir_sha256`) sees the files that were kept and nothing else.

### Which entries are kept

For every entry, in this order:

1. The path is checked (see "Safety"). Every entry is checked, kept or not.
2. `unpack_strip` removes that many leading components. An entry with no more components than that (the wrapper folder
   itself) is dropped.
3. If `unpack_include` is empty, the entry is kept. Otherwise it is kept when its remaining path starts with one of the
   prefixes.

A prefix matches whole path components, and ignores case, because the archives these are meant for were made on Windows. `BC45/BIN`
matches `bc45/bin/bcc32.exe`, and does not match `BC45/BINARIES/x`. Write prefixes with `/` (a `\` is accepted and turned into `/`).
A prefix may not be absolute, may not contain `..`, and may not be empty.

For an ISO image, names come from the Joliet tree when the disc has one (long, mixed-case names) and otherwise from the plain
ISO 9660 tree. A trailing `;1` version number is removed, and so is the lone trailing dot of a name without an extension.
Rock Ridge is not read. Multi-extent files (over 4 GiB) and interleaved files are refused with a clear error.

### Safety

An archive is untrusted input. The unpack refuses, and writes nothing, when an entry:

- has an absolute path, a `..` component, a backslash or a colon (so `..\x` and `C:/x` mean the same on every platform);
- is a symbolic link, a hard link, a device, a named pipe or a socket, and would be kept. Such an entry that the include rule
  discards is simply ignored, and is never created;
- has a name that would write over an earlier entry (files are created exclusively, so a repeat, or two names that differ only
  in case on a case-insensitive disk, is an error);
- on Windows, is named like a device (`CON`, `NUL`, `COM1` and so on) or ends in a dot or space.

Links are never created and never followed. The `pax_global_header` entry that forge tarballs start with is skipped.

Limits, counted on what is actually written or read, never on what a header claims:

| Limit | Value | What it stops |
|---|---|---|
| `DefaultMaxUnpackedBytes` | 1 GiB | total bytes written (an archive that expands far past its size) |
| `DefaultMaxUnpackedFiles` | 50 000 | files written |
| `DefaultMaxArchiveEntries` | 200 000 | entries looked at, kept or not |
| decompressed scan, `tar.gz` only | 4 times the byte limit | data that is read and skipped |

The constants are in `internal/assets/unpack.go`. An `Installer` can carry other numbers in its `Limits` field.

### Atomic

The tree is built in a temporary directory inside `unpacked/` and renamed to `unpacked/<name>` only when every entry has been
written. If the unpack fails, is cancelled, or the process is killed, either the previous tree is still there or nothing is. A
file named `.<name>.unpacked` beside the tree records which archive and rules made it, so a changed rule unpacks again and
an unchanged one does not. A killed process can leave a directory named `.reddington-unpack-...`; the next `tidy` removes it.

A failed unpack does not delete the verified download. Fix the rule and run again: the file is not fetched a second time.

## Private links

Public links need nothing: `archive.org` item links, raw files and public forge archives are fetched as they are.

For a private link, put the name of an environment variable in `token_env` and set that variable on the node:

```json
{ "name": "private-lib", "url": "https://forge.example/o/r/archive/abc123.tar.gz", "sha256": "...", "size": 1,
  "token_env": "FORGE_TOKEN" }
```

- The token is read when the download starts. It is never written to the manifest, the cache, the status page or a log, and no
  error message repeats it.
- The link must be `https`. A manifest that pairs `token_env` with an `http` link is refused when it is read.
- The header goes only to the original scheme, host and port. A redirect to a different host or port, or down to `http`, is
  followed without the header, and the header is not sent again if the chain later comes back to the original host. Download links on archive.org and on forges often redirect to a storage host, which is why this
  matters.
- If the variable is empty or unset, the install stops with an error that names the variable.

## Worked example: a compiler on an archive.org CD image

Everything in this example is a placeholder. The item name, file name, hash and size must be replaced with the real values for
the disc the project uses. Do not copy them.

```json
[
  {
    "name": "PLACEHOLDER-compiler-cd.iso",
    "url": "https://archive.org/download/PLACEHOLDER-ITEM-NAME/PLACEHOLDER-DISC-IMAGE.iso",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "size": 0,
    "unpack": "iso9660",
    "unpack_include": ["PLACEHOLDER-COMPILER/BIN", "PLACEHOLDER-COMPILER/LIB", "PLACEHOLDER-COMPILER/INCLUDE"]
  }
]
```

To fill it in for real:

1. Download the image once, by hand, from the archive.org item page.
2. Take its size and hash: `sha256sum disc.iso` and `wc -c < disc.iso` (or `Get-FileHash` and the file length in PowerShell).
   Put those two values in `sha256` and `size`.
3. Look inside the image to choose the prefixes: `tar -tf disc.iso` lists it on most systems. Keep only the compiler, linker,
   headers and libraries the build needs. The less you keep, the less each node writes.
4. The `url` is the direct `download` link of that file, not the item page.

On a node, the client downloads the image (a few hundred megabytes, once), checks the size and hash, stores the image, and
writes only the three folders to
`<user data dir>/<app>/assets/<project>/<config hash>/unpacked/PLACEHOLDER-compiler-cd.iso/`. The compiler is then at
`.../unpacked/PLACEHOLDER-compiler-cd.iso/PLACEHOLDER-COMPILER/BIN/`.

## List and tidy

`assets.List` reports an unpacked asset with its tree path, file count and total size, and the client prints an `unpacked` line
when it installs one. `tidy` treats an unpacked tree as one unit: the tree is one entry in the report with its bytes summed (its
stamp file is a second entry), both are kept exactly when their asset is kept, and a directory left by an interrupted unpack is
always removed.
